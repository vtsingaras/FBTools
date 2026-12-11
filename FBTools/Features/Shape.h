#pragma once

// Turns reflected fields into concrete member shapes (type + size) for the
// target. Shared by the C++ dumper and the IDA local type creator so both
// produce identical layouts.

#include <cstdint>
#include <string>
#include <vector>

#include "../Frostbite/TypeDb.h"

namespace fbt
{
	enum class Repr
	{
		Scalar,     // integer / bool / char / float of m_Basic
		Enum,       // m_TypeIndex
		Value,      // embedded value type m_TypeIndex
		ClassRef,   // pointer to class m_TypeIndex (or void)
		Array,      // dynamic array: pointer-sized handle to elements
		FixedArray, // m_Count elements of m_ElementBasic / m_ElementIndex
		CString,    // char*
		Opaque,     // m_Size bytes
	};

	struct MemberShape
	{
		std::string m_Name;        // unique, sanitised member name
		const FbField* m_Field = nullptr;
		uint32_t m_Offset = 0;
		uint32_t m_Size = 0;
		Repr m_Repr = Repr::Opaque;
		BasicType m_Basic = BasicType::Unknown;
		int m_TypeIndex = -1;
		int m_ElementIndex = -1;
		BasicType m_ElementBasic = BasicType::Unknown;
		uint32_t m_Count = 0;
		std::string m_Note;        // comment (original type name, truncation, ...)
	};

	struct TypeShape
	{
		int m_Base = -1;           // base class embedded at offset 0
		uint32_t m_BaseSize = 0;
		bool m_BaseFlattened = false; // base overlaps derived fields; emitted as padding
		std::vector<MemberShape> m_Members; // sorted, non-overlapping
		size_t m_Dropped = 0;      // fields that could not be placed
	};

	// Natural size of a scalar basic type (0 if not a fixed-size scalar).
	uint32_t ScalarSize( BasicType type, int ptrSize );

	TypeShape BuildShape( const TypeDb& db, int typeIndex );

	// Dependencies that must be defined before 'typeIndex' (base class and
	// embedded value types).
	std::vector<int> ShapeDependencies( const TypeDb& db, const TypeShape& shape );

	// Types in an order where dependencies come first (enums, then value
	// types and classes).
	std::vector<int> DefinitionOrder( const TypeDb& db );

	// Valid C++ identifier, not a keyword.
	std::string CppIdentifier( const std::string& name );
}
