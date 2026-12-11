#include "Ppc.h"

#include <algorithm>
#include <map>
#include <unordered_set>

#include <ida.hpp>
#include <bytes.hpp>
#include <funcs.hpp>

namespace fbt
{
	void PpcTocMap::Build( const Reader& reader )
	{
		m_EntryToc.clear( );
		m_Tocs.clear( );

		std::map<ea_t, size_t> TocVotes;

		for ( const auto& Seg : reader.Segments( ) )
		{
			if ( Seg.m_IsCode || Seg.m_IsBss || Seg.m_IsExtern )
				continue;

			size_t Size = static_cast< size_t >( Seg.m_End - Seg.m_Start );
			if ( Size < 8 )
				continue;

			std::vector<uint8_t> Buffer( Size );
			if ( get_bytes( Buffer.data( ), static_cast< ssize_t >( Size ), Seg.m_Start, GMB_READALL ) <= 0 )
				continue;

			for ( size_t Off = ( 4 - Seg.m_Start % 4 ) % 4; Off + 8 <= Size; Off += 4 )
			{
				ea_t Entry = static_cast< ea_t >( reader.Decode( Buffer.data( ) + Off, 4 ) );
				if ( !reader.IsCodePointer( Entry ) )
					continue;
				ea_t Toc = static_cast< ea_t >( reader.Decode( Buffer.data( ) + Off + 4, 4 ) );
				if ( !reader.IsMappedPointer( Toc ) || reader.IsCodePointer( Toc ) )
					continue;
				if ( get_func_start( Entry ) != Entry )
					continue;

				m_EntryToc.emplace( Entry, Toc );
				TocVotes[Toc]++;
			}
		}

		// Real TOC values are shared by many descriptors.
		for ( const auto& [Toc, Votes] : TocVotes )
		{
			if ( Votes >= 16 )
				m_Tocs.push_back( Toc );
		}
	}

	ea_t PpcTocMap::TocOfFunction( ea_t functionStart ) const
	{
		auto It = m_EntryToc.find( functionStart );
		if ( It == m_EntryToc.end( ) )
			return BADADDR;
		return std::find( m_Tocs.begin( ), m_Tocs.end( ), It->second ) != m_Tocs.end( ) ? It->second : BADADDR;
	}

	std::vector<ea_t> PpcFindTocLoads( const Reader& reader, const PpcTocMap& tocs, ea_t slot, size_t limit )
	{
		std::vector<ea_t> Out;

		for ( ea_t Toc : tocs.Tocs( ) )
		{
			int64_t D = static_cast< int64_t >( slot ) - static_cast< int64_t >( Toc );
			if ( D < -0x8000 || D > 0x7FFF )
				continue;

			// lwz rX, D(r2): 100000 ddddd 00010 iiiiiiiiiiiiiiii
			uint16_t Imm = static_cast< uint16_t >( D & 0xFFFF );
			compiled_binpat_vec_t Patterns;
			compiled_binpat_t& P = Patterns.push_back( );
			const uchar Bytes[4] = { 0x80, 0x02, static_cast< uchar >( Imm >> 8 ), static_cast< uchar >( Imm & 0xFF ) };
			const uchar Mask[4] = { 0xFC, 0x1F, 0xFF, 0xFF };
			P.bytes.append( Bytes, 4 );
			P.mask.append( Mask, 4 );

			for ( const auto& Seg : reader.Segments( ) )
			{
				if ( !Seg.m_IsCode )
					continue;

				ea_t Ea = Seg.m_Start;
				while ( Ea < Seg.m_End && Out.size( ) < limit )
				{
					ea_t Hit = bin_search( Ea, Seg.m_End, Patterns, BIN_SEARCH_FORWARD | BIN_SEARCH_BITMASK | BIN_SEARCH_NOSHOW | BIN_SEARCH_NOBREAK );
					if ( Hit == BADADDR )
						break;
					Ea = Hit + 4;

					if ( Hit % 4 != 0 )
						continue;

					ea_t Func = get_func_start( Hit );
					if ( Func != BADADDR && tocs.TocOfFunction( Func ) == Toc )
						Out.push_back( Hit );
				}
			}
		}
		return Out;
	}

	std::unordered_map<ea_t, std::vector<ea_t>> PpcFindPicLoads( const Reader& reader, const PpcTocMap& tocs,
																 const std::vector<ea_t>& slots, size_t maxFunctions )
	{
		std::unordered_map<ea_t, std::vector<ea_t>> Out;
		if ( slots.empty( ) )
			return Out;

		std::unordered_set<ea_t> SlotSet( slots.begin( ), slots.end( ) );

		// 1. Functions containing the PC idiom (bcl 20,31,$+4 or bl $+4).
		std::unordered_set<ea_t> Functions;
		static const uchar Idioms[2][4] = { { 0x42, 0x9F, 0x00, 0x05 }, { 0x48, 0x00, 0x00, 0x05 } };
		for ( const auto& Idiom : Idioms )
		{
			compiled_binpat_vec_t Patterns;
			Patterns.push_back( ).bytes.append( Idiom, 4 );

			for ( const auto& Seg : reader.Segments( ) )
			{
				if ( !Seg.m_IsCode )
					continue;
				ea_t Ea = Seg.m_Start;
				while ( Ea < Seg.m_End && Functions.size( ) < maxFunctions )
				{
					ea_t Hit = bin_search( Ea, Seg.m_End, Patterns, BIN_SEARCH_FORWARD | BIN_SEARCH_NOSHOW | BIN_SEARCH_NOBREAK );
					if ( Hit == BADADDR )
						break;
					Ea = Hit + 4;
					if ( Hit % 4 == 0 )
					{
						ea_t Func = get_func_start( Hit );
						if ( Func != BADADDR )
							Functions.insert( Func );
					}
				}
			}
		}

		// 2. In those functions, loads whose effective address is a wanted slot.
		for ( ea_t Func : Functions )
		{
			fchunk_info_t Chunk;
			if ( !get_fchunk_info( &Chunk, Func ) )
				continue;
			ea_t Toc = tocs.TocOfFunction( Func );
			std::map<std::pair<ea_t, int>, std::optional<uint64_t>> BaseCache;

			for ( ea_t Ea = Chunk.start_ea; Ea + 4 <= Chunk.end_ea; Ea += 4 )
			{
				uint32_t W = 0;
				if ( !reader.ReadU32( Ea, W ) || ( W >> 26 ) != 32 ) // lwz
					continue;
				int Ra = static_cast< int >( ( W >> 16 ) & 31 );
				if ( Ra <= 2 )
					continue;

				std::optional<uint64_t> Base = PpcTraceReg( reader, Ea, Ra, Toc );
				if ( !Base )
					continue;
				ea_t Address = static_cast< ea_t >( ( *Base + static_cast< uint64_t >( static_cast< int16_t >( W & 0xFFFF ) ) ) & 0xFFFFFFFFULL );
				if ( SlotSet.count( Address ) )
					Out[Address].push_back( Ea );
			}
			(void)BaseCache;
		}
		return Out;
	}

	std::optional<uint64_t> PpcTraceReg( const Reader& reader, ea_t at, int reg, ea_t toc, int depth )
	{
		if ( depth > 10 || reg < 0 || reg > 31 )
			return std::nullopt;
		if ( reg == 2 && toc != BADADDR )
			return static_cast< uint64_t >( toc );

		const bool NonVolatile = reg >= 14;
		fchunk_info_t Chunk;
		ea_t Floor = get_fchunk_info( &Chunk, at ) ? Chunk.start_ea : ( at > 0x400 ? at - 0x400 : 0 );
		const int Limit = NonVolatile ? 4096 : 96;

		ea_t Ea = at;
		for ( int i = 0; i < Limit; i++ )
		{
			if ( Ea < Floor + 4 )
				return std::nullopt;
			Ea -= 4;

			uint32_t W = 0;
			if ( !reader.ReadU32( Ea, W ) )
				return std::nullopt;

			uint32_t Op = W >> 26;
			int Rd = static_cast< int >( ( W >> 21 ) & 31 );
			int Ra = static_cast< int >( ( W >> 16 ) & 31 );
			int Rb = static_cast< int >( ( W >> 11 ) & 31 );
			int64_t Simm = static_cast< int16_t >( W & 0xFFFF );
			uint64_t Uimm = W & 0xFFFF;

			// Calls clobber volatile registers; branches end the straight line
			// for them. Non-volatile registers survive calls.
			if ( Op == 18 || Op == 16 || Op == 19 )
			{
				if ( NonVolatile )
					continue;
				// "bcl 20,31,$+4" right before "mflr" is part of the PC idiom.
				return std::nullopt;
			}

			switch ( Op )
			{
			case 14: // addi / li
			case 12: // addic
			case 13: // addic.
				if ( Rd != reg )
					continue;
				if ( Op == 14 && Ra == 0 )
					return static_cast< uint64_t >( Simm ) & 0xFFFFFFFFULL;
				if ( auto Base = PpcTraceReg( reader, Ea, Ra, toc, depth + 1 ) )
					return ( *Base + static_cast< uint64_t >( Simm ) ) & 0xFFFFFFFFULL;
				return std::nullopt;

			case 15: // addis / lis
				if ( Rd != reg )
					continue;
				if ( Ra == 0 )
					return ( static_cast< uint64_t >( Simm ) << 16 ) & 0xFFFFFFFFULL;
				if ( auto Base = PpcTraceReg( reader, Ea, Ra, toc, depth + 1 ) )
					return ( *Base + ( static_cast< uint64_t >( Simm ) << 16 ) ) & 0xFFFFFFFFULL;
				return std::nullopt;

			case 24: // ori rA, rS, uimm
				if ( Ra != reg )
					continue;
				if ( auto Base = PpcTraceReg( reader, Ea, Rd, toc, depth + 1 ) )
					return ( *Base | Uimm ) & 0xFFFFFFFFULL;
				return std::nullopt;

			case 32: // lwz rD, d(rA)
			{
				if ( Rd != reg )
					continue;
				std::optional<uint64_t> Base = Ra == 2 && toc != BADADDR ? std::optional<uint64_t>( toc ) :
					( Ra != 0 ? PpcTraceReg( reader, Ea, Ra, toc, depth + 1 ) : std::optional<uint64_t>( 0 ) );
				if ( !Base )
					return std::nullopt;
				uint32_t Value = 0;
				if ( !reader.ReadU32( static_cast< ea_t >( ( *Base + static_cast< uint64_t >( Simm ) ) & 0xFFFFFFFFULL ), Value ) )
					return std::nullopt;
				return Value;
			}

			case 31:
			{
				uint32_t Xo = ( W >> 1 ) & 0x3FF;
				if ( Xo == 339 && ( ( W >> 11 ) & 0x3FF ) == 0x100 ) // mflr rD
				{
					if ( Rd != reg )
						continue;
					// PC idiom: the preceding branch-and-link targets this insn.
					uint32_t Prev = 0;
					if ( reader.ReadU32( Ea - 4, Prev ) && ( Prev == 0x429F0005 || Prev == 0x48000005 ) )
						return static_cast< uint64_t >( Ea );
					return std::nullopt;
				}
				if ( Xo == 266 ) // add rD, rA, rB
				{
					if ( Rd != reg )
						continue;
					auto A = PpcTraceReg( reader, Ea, Ra, toc, depth + 1 );
					auto B = A ? PpcTraceReg( reader, Ea, Rb, toc, depth + 1 ) : std::nullopt;
					if ( A && B )
						return ( *A + *B ) & 0xFFFFFFFFULL;
					return std::nullopt;
				}
				if ( Xo == 444 ) // or rA, rS, rB (mr when rS == rB)
				{
					if ( Ra != reg )
						continue;
					if ( Rd == Rb )
						return PpcTraceReg( reader, Ea, Rd, toc, depth + 1 );
					return std::nullopt;
				}
				// Other X-form ALU ops writing rD (stores/compares don't).
				bool IsStoreOrCompare = Xo == 0 || Xo == 32 || Xo == 151 || Xo == 183 || Xo == 215 || Xo == 247 ||
					Xo == 407 || Xo == 439 || Xo == 149 || Xo == 181 || Xo == 662 || Xo == 918;
				if ( !IsStoreOrCompare && ( Rd == reg || Ra == reg ) )
					return std::nullopt;
				continue;
			}

			default:
			{
				// Any other write to 'reg' ends the trace (unknown value).
				bool WritesRd = ( Op >= 7 && Op <= 9 ) || ( Op >= 32 && Op <= 35 ) || ( Op >= 40 && Op <= 43 ) || Op == 46 || Op == 58;
				bool WritesRa = ( Op >= 20 && Op <= 30 ) || Op == 33 || Op == 35 || Op == 41 || Op == 43 ||
					( Op >= 37 && Op <= 39 && ( Op & 1 ) ) || Op == 45 || ( Op == 58 && ( W & 3 ) == 1 ) || ( Op == 62 && ( W & 3 ) == 1 );
				if ( ( WritesRd && Rd == reg ) || ( WritesRa && Ra == reg ) )
					return std::nullopt;
				continue;
			}
			}
		}
		return std::nullopt;
	}
}
