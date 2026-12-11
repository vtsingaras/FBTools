#include "Target.h"

#include <cstring>

#include <ida.hpp>
#include <idp.hpp>
#include <bytes.hpp>
#include <segment.hpp>

namespace fbt
{
	bool TargetInfo::IsPpc( ) const
	{
		return m_ProcId == PLFM_PPC;
	}

	bool TargetInfo::IsX86( ) const
	{
		return m_ProcId == PLFM_386;
	}

	std::string TargetInfo::PlatformName( ) const
	{
		if ( IsPpc( ) && m_BigEndian )
		{
			if ( m_FileFormat == "PE" || m_FileFormat == "XEX" )
				return "Xbox 360";
			// PS3 PPU images are loaded as 64-bit PowerPC (custom loaders may
			// not report ELF); Xbox 360 images are 32-bit databases.
			return m_DatabaseIs64 ? "PS3" : "Xbox 360";
		}

		if ( IsX86( ) )
			return m_PtrSize == 8 ? "PC x64" : "PC x86";

		return m_ProcName;
	}

	std::string TargetInfo::Describe( ) const
	{
		char Buffer[160];
		qsnprintf( Buffer, sizeof( Buffer ), "%s (%s, %s, %d-bit pointers, %s-endian)",
				   PlatformName( ).c_str( ),
				   m_ProcName.c_str( ),
				   m_FileFormat.empty( ) ? "?" : m_FileFormat.c_str( ),
				   m_PtrSize * 8,
				   m_BigEndian ? "big" : "little" );
		return Buffer;
	}

	TargetInfo QueryDatabaseTarget( )
	{
		TargetInfo Info;

		Info.m_ProcName = inf_get_procname( ).c_str( );
		Info.m_BigEndian = inf_is_be( );
		Info.m_DatabaseIs64 = inf_is_64bit( );
		Info.m_ProcId = PH.id;

		switch ( inf_get_filetype( ) )
		{
		case f_ELF: Info.m_FileFormat = "ELF"; break;
		case f_PE: Info.m_FileFormat = "PE"; break;
		case f_BIN: Info.m_FileFormat = "BIN"; break;
		default: Info.m_FileFormat = ""; break;
		}

		Info.m_PtrSize = Info.m_DatabaseIs64 ? 8 : 4;

		// PS3 PPU executables are 64-bit PowerPC code with a 32-bit userland
		// address space: every data pointer is 32 bits wide. (Auto-detection
		// still scores both sizes.)
		if ( Info.IsPpc( ) && Info.m_BigEndian && Info.m_DatabaseIs64 )
		{
			ea_t MaxEa = inf_get_max_ea( );
			if ( MaxEa != BADADDR && MaxEa <= 0x100000000ULL )
				Info.m_PtrSize = 4;
		}

		return Info;
	}

	Reader::Reader( const TargetInfo& target )
		: m_Target( target )
	{
		int Count = get_segm_qty( );

		for ( int i = 0; i < Count; i++ )
		{
			segment_info_t Info;

			if ( !get_segment_info_by_num( &Info, i, GSI_NAME | GSI_SCLASS ) )
				continue;

			SegmentRange Range;
			Range.m_Start = Info.start_ea;
			Range.m_End = Info.end_ea;
			Range.m_Type = Info.get_type( );
			Range.m_Perm = Info.get_perm( );
			Range.m_Name = Info.get_name( );
			Range.m_IsCode = Range.m_Type == SEG_CODE || ( Range.m_Perm & SEGPERM_EXEC ) != 0;
			Range.m_IsBss = Range.m_Type == SEG_BSS;
			Range.m_IsExtern = Range.m_Type == SEG_XTRN || Range.m_Type == SEG_IMP;

			m_Segments.push_back( Range );
		}
	}

	const SegmentRange* Reader::SegmentOf( ea_t ea ) const
	{
		if ( ea == BADADDR )
			return nullptr;

		// Segments are sorted by address; binary search.
		size_t Lo = 0, Hi = m_Segments.size( );
		while ( Lo < Hi )
		{
			size_t Mid = ( Lo + Hi ) / 2;
			const auto& Seg = m_Segments[Mid];

			if ( ea < Seg.m_Start )
				Hi = Mid;
			else if ( ea >= Seg.m_End )
				Lo = Mid + 1;
			else
				return &Seg;
		}
		return nullptr;
	}

	bool Reader::IsReadable( ea_t ea, size_t size ) const
	{
		if ( size == 0 )
			return false;

		const auto* Seg = SegmentOf( ea );
		if ( !Seg )
			return false;

		if ( ea + size < ea || ea + size > Seg->m_End )
			return false;

		return is_loaded( ea ) && is_loaded( ea + size - 1 );
	}

	bool Reader::IsDataPointer( ea_t ea ) const
	{
		return ea != 0 && ea != BADADDR && IsReadable( ea, 1 );
	}

	bool Reader::IsMappedPointer( ea_t ea ) const
	{
		return ea != 0 && ea != BADADDR && SegmentOf( ea ) != nullptr;
	}

	bool Reader::IsCodePointer( ea_t ea ) const
	{
		const auto* Seg = SegmentOf( ea );
		return ea != 0 && Seg && Seg->m_IsCode;
	}

	bool Reader::ReadBytes( ea_t ea, void* out, size_t size ) const
	{
		if ( !IsReadable( ea, size ) )
			return false;

		ssize_t Read = get_bytes( out, static_cast< ssize_t >( size ), ea );
		return Read == static_cast< ssize_t >( size );
	}

	uint64_t Reader::Decode( const uint8_t* p, int width ) const
	{
		uint64_t Value = 0;

		if ( m_Target.m_BigEndian )
		{
			for ( int i = 0; i < width; i++ )
				Value = ( Value << 8 ) | p[i];
		}
		else
		{
			for ( int i = width - 1; i >= 0; i-- )
				Value = ( Value << 8 ) | p[i];
		}

		return Value;
	}

	bool Reader::ReadUint( ea_t ea, int width, uint64_t& out ) const
	{
		if ( width != 1 && width != 2 && width != 4 && width != 8 )
			return false;

		uint8_t Buffer[8];
		if ( !ReadBytes( ea, Buffer, static_cast< size_t >( width ) ) )
			return false;

		out = Decode( Buffer, width );
		return true;
	}

	bool Reader::ReadU8( ea_t ea, uint8_t& out ) const
	{
		uint64_t Value;
		if ( !ReadUint( ea, 1, Value ) )
			return false;
		out = static_cast< uint8_t >( Value );
		return true;
	}

	bool Reader::ReadU16( ea_t ea, uint16_t& out ) const
	{
		uint64_t Value;
		if ( !ReadUint( ea, 2, Value ) )
			return false;
		out = static_cast< uint16_t >( Value );
		return true;
	}

	bool Reader::ReadU32( ea_t ea, uint32_t& out ) const
	{
		uint64_t Value;
		if ( !ReadUint( ea, 4, Value ) )
			return false;
		out = static_cast< uint32_t >( Value );
		return true;
	}

	bool Reader::ReadPtr( ea_t ea, ea_t& out ) const
	{
		uint64_t Value;
		if ( !ReadUint( ea, m_Target.m_PtrSize, Value ) )
			return false;
		out = static_cast< ea_t >( Value );
		return true;
	}

	bool Reader::ReadCString( ea_t ea, std::string& out, size_t maxLen ) const
	{
		auto Cached = m_StringCache.find( ea );
		if ( Cached != m_StringCache.end( ) )
		{
			out = Cached->second;
			return true;
		}

		if ( m_BadStrings.count( ea ) )
			return false;

		const auto* Seg = SegmentOf( ea );
		if ( !Seg || maxLen == 0 )
		{
			m_BadStrings[ea] = true;
			return false;
		}

		size_t Avail = static_cast< size_t >( Seg->m_End - ea );
		size_t Want = maxLen + 1 < Avail ? maxLen + 1 : Avail;

		std::vector<char> Buffer( Want, 0 );
		ssize_t Read = get_bytes( Buffer.data( ), static_cast< ssize_t >( Want ), ea );
		if ( Read <= 0 )
		{
			m_BadStrings[ea] = true;
			return false;
		}

		size_t Length = 0;
		bool Terminated = false;

		for ( ; Length < static_cast< size_t >( Read ); Length++ )
		{
			char c = Buffer[Length];
			if ( c == 0 )
			{
				Terminated = true;
				break;
			}
			if ( c < 0x20 || c > 0x7E )
				break;
		}

		if ( !Terminated || Length == 0 )
		{
			m_BadStrings[ea] = true;
			return false;
		}

		out.assign( Buffer.data( ), Length );
		m_StringCache[ea] = out;
		return true;
	}
}
