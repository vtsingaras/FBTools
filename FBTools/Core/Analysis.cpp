#include "Analysis.h"

#include "Ppc.h"

#include <ida.hpp>
#include <idp.hpp>
#include <bytes.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <regfinder.hpp>
#include <segment.hpp>
#include <ua.hpp>
#include <xref.hpp>

namespace fbt
{
	std::vector<ea_t> CodeDataRefsTo( ea_t ea, size_t limit )
	{
		std::vector<ea_t> Out;
		xrefblk_t Xref;

		for ( bool Ok = Xref.first_to( ea, XREF_DATA ); Ok && Out.size( ) < limit; Ok = Xref.next_to( ) )
		{
			if ( is_code( get_flags( Xref.from ) ) )
				Out.push_back( Xref.from );
		}
		return Out;
	}

	std::vector<ea_t> WritesTo( ea_t ea, size_t limit )
	{
		std::vector<ea_t> Out;
		xrefblk_t Xref;

		for ( bool Ok = Xref.first_to( ea, XREF_DATA ); Ok && Out.size( ) < limit; Ok = Xref.next_to( ) )
		{
			if ( Xref.type == dr_W && is_code( get_flags( Xref.from ) ) )
				Out.push_back( Xref.from );
		}
		return Out;
	}

	namespace
	{
		bool ChunkBounds( ea_t ea, ea_t& start, ea_t& end )
		{
			fchunk_info_t Chunk;
			if ( get_fchunk_info( &Chunk, ea ) )
			{
				start = Chunk.start_ea;
				end = Chunk.end_ea;
				return true;
			}

			// Not inside a function: stay inside the segment.
			segment_info_t Seg;
			if ( !get_segment_info( &Seg, ea ) )
				return false;
			start = Seg.start_ea;
			end = Seg.end_ea;
			return true;
		}
	}

	ea_t FindNextCall( ea_t from, int maxInsns )
	{
		ea_t Start, End;
		if ( !ChunkBounds( from, Start, End ) )
			return BADADDR;

		ea_t Ea = from;
		for ( int i = 0; i < maxInsns; i++ )
		{
			Ea = next_head( Ea, End );
			if ( Ea == BADADDR || Ea >= End )
				return BADADDR;

			insn_t Insn;
			if ( decode_insn( &Insn, Ea ) <= 0 )
				return BADADDR;

			if ( is_call_insn( Insn ) )
				return Ea;
		}
		return BADADDR;
	}

	ea_t CallTarget( ea_t call )
	{
		xrefblk_t Xref;
		for ( bool Ok = Xref.first_from( call, XREF_NOFLOW ); Ok; Ok = Xref.next_from( ) )
		{
			if ( Xref.iscode && ( Xref.type == fl_CN || Xref.type == fl_CF ) )
				return Xref.to;
		}
		return BADADDR;
	}

	namespace
	{
		std::optional<uint64_t> RegValue( ea_t ea, const char* regName )
		{
			int Reg = str2reg( regName );
			if ( Reg < 0 )
				return std::nullopt;

			uint64 Value = 0;
			if ( find_reg_value( &Value, ea, Reg ) == 1 )
				return static_cast< uint64_t >( Value );

			return std::nullopt;
		}

		// x86-32: stack arguments pushed right-to-left; the push nearest to the
		// call is the first stack argument.
		void CollectPushes( ea_t call, int count, std::vector<std::optional<uint64_t>>& out )
		{
			ea_t Start, End;
			if ( !ChunkBounds( call, Start, End ) )
				return;

			ea_t Ea = call;
			for ( int i = 0; i < 32 && static_cast< int >( out.size( ) ) < count; i++ )
			{
				Ea = prev_head( Ea, Start );
				if ( Ea == BADADDR || Ea < Start )
					break;

				insn_t Insn;
				if ( decode_insn( &Insn, Ea ) <= 0 )
					break;

				if ( is_call_insn( Insn ) )
					break;

				qstring Mnem;
				print_insn_mnem( &Mnem, Ea );
				if ( Mnem != "push" )
					continue;

				const op_t& Op = Insn.ops[0];
				if ( Op.type == o_imm )
					out.push_back( static_cast< uint64_t >( Op.value ) );
				else if ( Op.type == o_reg )
				{
					uint64 Value = 0;
					if ( find_reg_value( &Value, Ea, Op.reg ) == 1 )
						out.push_back( static_cast< uint64_t >( Value ) );
					else
						out.push_back( std::nullopt );
				}
				else
					out.push_back( std::nullopt );
			}
		}
	}

	std::vector<std::optional<uint64_t>> ResolveCallArgs( const TargetInfo& target, ea_t call, int count, const Reader* reader, ea_t toc )
	{
		std::vector<std::optional<uint64_t>> Args;

		if ( target.IsPpc( ) )
		{
			static const char* const Regs[] = { "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10" };
			for ( int i = 0; i < count && i < 8; i++ )
			{
				auto Value = RegValue( call, Regs[i] );
				if ( !Value && reader )
					Value = PpcTraceReg( *reader, call, 3 + i, toc );
				Args.push_back( Value );
			}
		}
		else if ( target.IsX86( ) && !target.m_DatabaseIs64 )
		{
			// __thiscall: this in ecx, the rest on the stack.
			Args.push_back( RegValue( call, "ecx" ) );

			std::vector<std::optional<uint64_t>> Stack;
			CollectPushes( call, count - 1, Stack );
			for ( auto& Value : Stack )
				Args.push_back( Value );
		}
		else if ( target.IsX86( ) )
		{
			static const char* const Regs[] = { "rcx", "rdx", "r8", "r9" };
			for ( int i = 0; i < count && i < 4; i++ )
				Args.push_back( RegValue( call, Regs[i] ) );
		}

		while ( static_cast< int >( Args.size( ) ) < count )
			Args.push_back( std::nullopt );

		return Args;
	}

	std::optional<uint64_t> ResolveStoredValue( ea_t store, const Reader* reader, ea_t toc )
	{
		insn_t Insn;
		if ( decode_insn( &Insn, store ) <= 0 )
			return std::nullopt;

		uint32 Feature = Insn.get_canon_feature( PH );

		for ( int i = 0; i < UA_MAXOP; i++ )
		{
			const op_t& Op = Insn.ops[i];
			if ( Op.type == o_void )
				break;

			// Skip the destination operand.
			if ( has_cf_chg( Feature, i ) )
				continue;

			if ( Op.type == o_imm )
				return static_cast< uint64_t >( Op.value );

			if ( Op.type == o_reg )
			{
				uint64 Value = 0;
				if ( find_reg_value( &Value, store, Op.reg ) == 1 )
					return static_cast< uint64_t >( Value );
				if ( reader && reader->Target( ).IsPpc( ) )
				{
					qstring RegName;
					if ( get_reg_name( &RegName, Op.reg, 4 ) > 0 && RegName.length( ) >= 2 && RegName[0] == 'r' )
						return PpcTraceReg( *reader, store, std::atoi( RegName.c_str( ) + 1 ), toc );
				}
				return std::nullopt;
			}
		}
		return std::nullopt;
	}

	bool SetNameUnique( ea_t ea, const std::string& name )
	{
		if ( ea == BADADDR || name.empty( ) )
			return false;

		// Already named like this (re-running the action).
		qstring Current = get_name( ea );
		if ( Current == name.c_str( ) )
			return true;

		// Names can only be placed on item heads. A record inside an
		// auto-created data array (common in .bss) needs that array undefined;
		// code is never touched.
		flags64_t Flags = get_flags( ea );
		if ( is_tail( Flags ) )
		{
			ea_t Head = get_item_head( ea );
			if ( Head == BADADDR || is_code( get_flags( Head ) ) || has_user_name( get_flags( Head ) ) )
				return false;
			del_items( Head, DELIT_SIMPLE, static_cast< asize_t >( ea - Head + 1 ) );
		}

		if ( set_name( ea, name.c_str( ), SN_NOWARN | SN_NOCHECK ) )
			return true;

		// Name taken: add a suffix.
		for ( int i = 1; i < 64; i++ )
		{
			std::string Candidate = name + "_" + std::to_string( i );
			if ( set_name( ea, Candidate.c_str( ), SN_NOWARN | SN_NOCHECK ) )
				return true;
		}
		return false;
	}

	namespace
	{
		uint8_t HexNibble( char c )
		{
			if ( c >= '0' && c <= '9' ) return static_cast< uint8_t >( c - '0' );
			if ( c >= 'A' && c <= 'F' ) return static_cast< uint8_t >( c - 'A' + 10 );
			if ( c >= 'a' && c <= 'f' ) return static_cast< uint8_t >( c - 'a' + 10 );
			return 0xFF;
		}
	}

	ea_t FindPattern( const char* pattern, const TargetInfo& target )
	{
		compiled_binpat_vec_t Patterns;
		compiled_binpat_t& Pattern = Patterns.push_back( );
		bool HasMask = false;
		int RelStart = -1, RelEnd = -1;

		for ( const char* p = pattern; *p; )
		{
			char c = *p;
			if ( c == ' ' ) { p++; continue; }
			if ( c == '[' ) { RelStart = static_cast< int >( Pattern.bytes.size( ) ); p++; continue; }
			if ( c == ']' ) { RelEnd = static_cast< int >( Pattern.bytes.size( ) ); p++; continue; }

			if ( c == '?' )
			{
				Pattern.bytes.push_back( 0 );
				Pattern.mask.push_back( 0 );
				HasMask = true;
				p += ( p[1] == '?' ) ? 2 : 1;
				continue;
			}

			uint8_t Hi = HexNibble( p[0] );
			uint8_t Lo = p[1] ? HexNibble( p[1] ) : 0xFF;
			if ( Hi == 0xFF || Lo == 0xFF )
				return BADADDR; // malformed pattern

			Pattern.bytes.push_back( static_cast< uchar >( ( Hi << 4 ) | Lo ) );
			Pattern.mask.push_back( 0xFF );
			p += 2;
		}

		if ( Pattern.bytes.empty( ) )
			return BADADDR;
		if ( !HasMask )
			Pattern.mask.clear( );

		Reader R( target );
		ea_t Found = BADADDR;

		for ( const auto& Seg : R.Segments( ) )
		{
			if ( Seg.m_IsBss || Seg.m_IsExtern )
				continue;

			Found = bin_search( Seg.m_Start, Seg.m_End, Patterns, BIN_SEARCH_FORWARD | BIN_SEARCH_NOSHOW | BIN_SEARCH_NOBREAK );
			if ( Found != BADADDR )
				break;
		}

		if ( Found == BADADDR || RelStart < 0 )
			return Found;

		int RelSize = ( RelEnd > RelStart ) ? RelEnd - RelStart : 4;
		ea_t At = Found + static_cast< ea_t >( RelStart );
		uint64_t Raw = 0;

		if ( !R.ReadUint( At, RelSize, Raw ) )
			return BADADDR;

		// x86-32 encodes absolute addresses; x64 code uses rip-relative
		// displacements measured from the end of the field.
		const auto* Seg = R.SegmentOf( Found );
		segment_info_t Info;
		bool Is64Code = get_segment_info( &Info, Found ) && Info.is_64bit( );

		if ( RelSize == 4 && Is64Code )
			return At + 4 + static_cast< ea_t >( static_cast< int64_t >( static_cast< int32_t >( Raw ) ) );
		if ( RelSize == 4 || RelSize == 8 )
			return static_cast< ea_t >( Raw );
		if ( RelSize == 1 )
			return At + 1 + static_cast< ea_t >( static_cast< int64_t >( static_cast< int8_t >( Raw ) ) );
		if ( RelSize == 2 )
			return At + 2 + static_cast< ea_t >( static_cast< int64_t >( static_cast< int16_t >( Raw ) ) );

		(void)Seg;
		return BADADDR;
	}
}
