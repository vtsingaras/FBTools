#pragma once

// PowerPC64 ELF helpers (PS3 PPU, Xbox 360 shares the instruction set).
//
// Code built with multiple TOCs loads data addresses with "lwz rX, d(r2)",
// where r2 is the per-function TOC from the function descriptor (.opd).
// IDA creates no data xrefs for those loads, so FBTools resolves them itself.

#include <cstdint>
#include <optional>
#include <unordered_map>
#include <vector>

#include <pro.h>

#include "Target.h"

namespace fbt
{
	class PpcTocMap
	{
	public:
		// Collects {entry, toc} function descriptors from the data segments.
		void Build( const Reader& reader );

		bool Empty( ) const { return m_Tocs.empty( ); }
		ea_t TocOfFunction( ea_t functionStart ) const;
		const std::vector<ea_t>& Tocs( ) const { return m_Tocs; }

	private:
		std::unordered_map<ea_t, ea_t> m_EntryToc;
		std::vector<ea_t> m_Tocs;
	};

	// Instructions "lwz rX, (slot - toc)(r2)" in functions whose TOC is 'toc'.
	std::vector<ea_t> PpcFindTocLoads( const Reader& reader, const PpcTocMap& tocs, ea_t slot, size_t limit = 64 );

	// Position-independent code addresses its GOT through a base register set
	// up with "bcl 20,31,$+4; mflr rX; addis/addi rX". Returns, for every slot
	// in 'slots', the "lwz rD, d(rBase)" instructions that load it.
	std::unordered_map<ea_t, std::vector<ea_t>> PpcFindPicLoads( const Reader& reader, const PpcTocMap& tocs,
																 const std::vector<ea_t>& slots, size_t maxFunctions = 4096 );

	// Value of GPR 'reg' just before 'at', by walking back through simple
	// address arithmetic (li/lis/addi/addic/addis/ori/mr/add/lwz, and the
	// bcl/mflr PC idiom). Volatile registers stop at calls; non-volatile ones
	// (r14-r31) are followed back to the function start. 'toc' is r2.
	std::optional<uint64_t> PpcTraceReg( const Reader& reader, ea_t at, int reg, ea_t toc, int depth = 0 );
}
