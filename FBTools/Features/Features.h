#pragma once

#include <string>

#include "../Frostbite/TypeDb.h"

namespace fbt
{
	extern const char* const kFbToolsVersion;

	// Prints the loaded types (and statistics) to the output window.
	void PrintTypes( const TypeDb& db, bool verbose );

	struct RenameStats
	{
		size_t m_Renamed = 0;
		size_t m_Unchanged = 0;     // already had exactly this name
		size_t m_KeptExisting = 0;
		size_t m_Failed = 0;
	};

	// Names TypeInfoData records, TypeInfo objects, field tables, module infos,
	// default instances and create functions. Existing user/debug-info names are
	// kept unless 'overwrite' is set.
	RenameStats RenameTypeInfo( const TypeDb& db, bool overwrite );

	// C++ header with exact target offsets.
	bool DumpCpp( const TypeDb& db, const std::string& path, std::string* error );

	// FBTools text type dump (.fbt), see README.
	bool DumpFbt( const TypeDb& db, const std::string& path, std::string* error );

	struct LocalTypeStats
	{
		size_t m_Enums = 0;
		size_t m_Structs = 0;
		size_t m_Skipped = 0;   // existing non-FBTools types left alone
		size_t m_Failed = 0;
		size_t m_DroppedFields = 0;
	};

	// Creates IDA local types (enums and fixed-layout structs) under
	// 'nameSpace::'. Pointers are emitted with the target pointer width.
	LocalTypeStats CreateLocalTypes( const TypeDb& db, const std::string& nameSpace, bool overwrite );

	struct MessageStats
	{
		size_t m_Messages = 0;
		size_t m_Vtables = 0;
		size_t m_SharedSlots = 0;
		size_t m_Constructors = 0;
		size_t m_Handlers = 0;
		std::string m_Note;
	};

	MessageStats RenameMessages( const TypeDb& db );
	MessageStats FindMessageHandlers( const TypeDb& db );
}
