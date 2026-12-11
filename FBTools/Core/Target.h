#pragma once

// Target memory access.
//
// Everything FBTools reads from the database goes through Reader. The pointer
// size and byte order describe the *target* (for example a PS3 PPU image:
// big-endian with 32-bit pointers inside a 64-bit PPC database), never the
// host. Every read is bounds-checked against the database segments and fails
// instead of returning garbage when bytes are not loaded.

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include <pro.h>

namespace fbt
{
	struct SegmentRange
	{
		ea_t m_Start = BADADDR;
		ea_t m_End = BADADDR;
		uchar m_Type = 0;
		uchar m_Perm = 0;
		bool m_IsCode = false;   // executable / code segment
		bool m_IsBss = false;    // no initialised bytes expected
		bool m_IsExtern = false; // import stubs etc.
		std::string m_Name;

		bool Contains( ea_t ea ) const { return ea >= m_Start && ea < m_End; }
	};

	struct TargetInfo
	{
		int m_PtrSize = 4;
		bool m_BigEndian = false;
		int m_ProcId = -1;          // PLFM_*
		bool m_DatabaseIs64 = false;
		std::string m_ProcName;
		std::string m_FileFormat;   // "ELF", "PE", ...

		bool IsPpc( ) const;
		bool IsX86( ) const;
		std::string PlatformName( ) const; // "PS3", "PC x86", "PC x64", ...
		std::string Describe( ) const;
	};

	// Reads the processor/endianness from the database. The pointer size
	// defaults to the database bitness except for 64-bit PowerPC ELF images
	// (PS3 PPU), whose data pointers are 32-bit.
	TargetInfo QueryDatabaseTarget( );

	class Reader
	{
	public:
		explicit Reader( const TargetInfo& target );

		const TargetInfo& Target( ) const { return m_Target; }
		int PtrSize( ) const { return m_Target.m_PtrSize; }
		const std::vector<SegmentRange>& Segments( ) const { return m_Segments; }

		const SegmentRange* SegmentOf( ea_t ea ) const;

		// [ea, ea+size) lies inside one segment and every byte is loaded.
		bool IsReadable( ea_t ea, size_t size = 1 ) const;

		// Non-null pointer into a segment with loaded bytes.
		bool IsDataPointer( ea_t ea ) const;
		// Non-null pointer into any segment (bss included).
		bool IsMappedPointer( ea_t ea ) const;
		bool IsCodePointer( ea_t ea ) const;

		bool ReadBytes( ea_t ea, void* out, size_t size ) const;
		bool ReadUint( ea_t ea, int width, uint64_t& out ) const;
		bool ReadU8( ea_t ea, uint8_t& out ) const;
		bool ReadU16( ea_t ea, uint16_t& out ) const;
		bool ReadU32( ea_t ea, uint32_t& out ) const;
		bool ReadPtr( ea_t ea, ea_t& out ) const;

		// Decodes an integer of 'width' bytes from a host buffer using the
		// target byte order.
		uint64_t Decode( const uint8_t* p, int width ) const;

		// Bounded C string read: printable ASCII only, at most maxLen bytes,
		// must be NUL terminated inside the segment. Results are cached.
		bool ReadCString( ea_t ea, std::string& out, size_t maxLen = 256 ) const;

	private:
		TargetInfo m_Target;
		std::vector<SegmentRange> m_Segments;
		mutable std::unordered_map<ea_t, std::string> m_StringCache;
		mutable std::unordered_map<ea_t, bool> m_BadStrings;
	};
}
