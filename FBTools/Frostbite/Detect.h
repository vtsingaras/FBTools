#pragma once

#include <memory>
#include <string>
#include <vector>

#include "Layout.h"
#include "TypeDb.h"

namespace fbt
{
	struct DetectOptions
	{
		FbVersion m_Version = FbVersion::Unknown; // Unknown = auto
		int m_PtrSize = 0;                        // 0 = auto
		int m_BigEndian = -1;                     // -1 = from database
		LoadMode m_Mode = LoadMode::Auto;
		ea_t m_ListHead = BADADDR;                // list mode: address of the first-TypeInfo global

		std::string Describe( ) const;
	};

	struct DetectResult
	{
		Layout m_Layout;
		TargetInfo m_Target;
		LoadMode m_Mode = LoadMode::Auto;
		ea_t m_ListHead = BADADDR;
		std::string m_How;
		std::vector<std::string> m_Log; // per-candidate scores
	};

	// Picks the Frostbite version, pointer size and loading mode for the
	// current database, honouring any manual overrides.
	bool Detect( const DetectOptions& options, DetectResult& out );

	// Builds the type database for a detection result.
	std::unique_ptr<TypeDb> LoadTypes( const DetectResult& result );
}
