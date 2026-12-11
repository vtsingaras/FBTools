#pragma once

// Code analysis helpers used to recover reflection data that only exists as
// arguments of constructor calls or as stores in static initialisers.
// Processor specific knowledge is limited to the calling conventions listed
// in ResolveCallArgs; everything else goes through IDA's register tracker.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <pro.h>

#include "Target.h"

namespace fbt
{
	// Code addresses (instruction heads) with a data reference to 'ea'.
	std::vector<ea_t> CodeDataRefsTo( ea_t ea, size_t limit = 4096 );

	// Addresses of instructions that write to 'ea' (data xrefs of type dr_W).
	std::vector<ea_t> WritesTo( ea_t ea, size_t limit = 64 );

	// First call instruction after 'from' within 'maxInsns' instructions,
	// without leaving the containing function chunk. BADADDR if none.
	ea_t FindNextCall( ea_t from, int maxInsns = 16 );

	// Target of a direct call (BADADDR for indirect calls).
	ea_t CallTarget( ea_t call );

	// Values of the first 'count' arguments (argument 0 is 'this' for member
	// functions) at a call site. Supported conventions: PowerPC (r3..r10),
	// x86 __thiscall (ecx + pushes), x64 Microsoft (rcx, rdx, r8, r9).
	// On PowerPC, values IDA's register tracker can't see (TOC loads) are
	// traced with 'toc' as r2 when a reader is given.
	std::vector<std::optional<uint64_t>> ResolveCallArgs( const TargetInfo& target, ea_t call, int count,
														  const Reader* reader = nullptr, ea_t toc = BADADDR );

	// Value written by a store instruction ("stw r3, x(r6)", "mov [x], ecx",
	// "mov [x], offset y").
	std::optional<uint64_t> ResolveStoredValue( ea_t store, const Reader* reader = nullptr, ea_t toc = BADADDR );

	// Mangled-or-readable naming helper: sets a name, appending a numeric suffix
	// when the name is taken. Returns false if IDA rejected the name.
	bool SetNameUnique( ea_t ea, const std::string& name );

	// Masked byte pattern ("48 8B 05 [ ?? ?? ?? ?? ]"); brackets mark the
	// pointer/displacement to resolve. Searches all loaded segments.
	ea_t FindPattern( const char* pattern, const TargetInfo& target );
}
