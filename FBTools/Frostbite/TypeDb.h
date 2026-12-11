#pragma once

// In-memory model of a game's reflection data, built once from the database
// and shared by every action (rename, dumpers, local types, messages).

#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include <pro.h>

#include "Layout.h"
#include "../Core/Ppc.h"
#include "../Core/Target.h"

namespace fbt
{
	struct FbField
	{
		std::string m_Name;
		ea_t m_Record = BADADDR;        // FieldInfoData
		uint16_t m_Flags = 0;
		uint32_t m_Offset = 0;          // byte offset (fields) / value (enums)
		int64_t m_EnumValue = 0;
		uint16_t m_ArraySize = 0;       // FB1.5 fixed arrays
		ea_t m_TypeObject = BADADDR;    // TypeInfo object of the field type
		ea_t m_SecondaryObject = BADADDR; // FB1.5: array element type
		int m_Type = -1;                // index into TypeDb::m_Types
		int m_Secondary = -1;
		BasicType m_FlagType = BasicType::Unknown; // type code from the field's own flags
	};

	struct FbType
	{
		std::string m_Name;
		ea_t m_Data = BADADDR;          // TypeInfoData (static record)
		ea_t m_Object = BADADDR;        // TypeInfo object (runtime object, may be in .bss)
		uint16_t m_Flags = 0;
		int m_Category = 0;
		int m_Code = 0;
		BasicType m_Basic = BasicType::Unknown;
		TypeKind m_Kind = TypeKind::Unknown;
		uint32_t m_Size = 0;
		uint32_t m_Alignment = 0;
		uint32_t m_FieldCount = 0;
		std::string m_Module;
		ea_t m_ModuleEa = BADADDR;

		ea_t m_SuperObject = BADADDR;   // classes
		int m_Super = -1;
		ea_t m_FieldsEa = BADADDR;      // FieldInfoData array
		ea_t m_DefaultInstance = BADADDR;
		ea_t m_CreateFunction = BADADDR; // ClassInfo create function (or PPC OPD)
		ea_t m_ElementObject = BADADDR; // arrays
		int m_Element = -1;

		std::vector<FbField> m_Fields;

		bool IsClass( ) const { return m_Kind == TypeKind::Class; }
		bool IsValueType( ) const { return m_Kind == TypeKind::ValueType; }
		bool IsEnum( ) const { return m_Kind == TypeKind::Enum; }
	};

	enum class LoadMode
	{
		Auto,
		List,   // walk the runtime TypeInfo list (memory dumps)
		Scan,   // scan static TypeInfoData records (executables on disk)
	};

	struct LoadStats
	{
		size_t m_Records = 0;
		size_t m_Classes = 0;
		size_t m_ValueTypes = 0;
		size_t m_Enums = 0;
		size_t m_Primitives = 0;
		size_t m_Arrays = 0;
		size_t m_Actions = 0;
		size_t m_Other = 0;
		size_t m_Fields = 0;
		size_t m_EnumValues = 0;
		size_t m_ObjectsMapped = 0;
		size_t m_SupersResolved = 0;
		size_t m_ClassesWithSuper = 0;
		size_t m_FieldTypesResolved = 0;
		size_t m_FieldTypesFromStores = 0;
		size_t m_FieldTypesUnresolved = 0;
		size_t m_ClassesMissingFields = 0;
		size_t m_Rejected = 0;

		std::string Summary( ) const;
	};

	class TypeDb
	{
	public:
		TypeDb( const Layout& layout, const TargetInfo& target );

		// List mode: 'listHead' is the address of the global holding the first
		// TypeInfo* (e.g. TypeManager::c_firstRegisteredType).
		bool LoadFromList( ea_t listHead );

		// Static mode: scan data segments for TypeInfoData records and recover
		// TypeInfo objects / class data from the initialiser code.
		bool LoadByScan( );

		// Quick scan used by auto-detection: counts records that validate under
		// this layout without building anything. Bounded by maxRecords.
		size_t ScoreLayout( size_t maxRecords, size_t* validatedFieldTables = nullptr );

		const Layout& GetLayout( ) const { return m_Layout; }
		const TargetInfo& Target( ) const { return m_Target; }
		const Reader& GetReader( ) const { return m_Reader; }
		const LoadStats& Stats( ) const { return m_Stats; }
		LoadMode Mode( ) const { return m_Mode; }
		ea_t ListHead( ) const { return m_ListHead; }

		std::vector<FbType>& Types( ) { return m_Types; }
		const std::vector<FbType>& Types( ) const { return m_Types; }

		const FbType* ByObject( ea_t object ) const;
		const FbType* ByData( ea_t data ) const;
		const FbType* ByName( const std::string& name ) const;
		int IndexOf( const FbType* type ) const;

		// Name used in generated code / IDA types (unique, sanitised).
		const std::string& UniqueName( int index ) const { return m_UniqueNames[static_cast< size_t >( index )]; }

	private:
		bool ParseRecord( ea_t data, FbType& out, bool strict );
		bool ValidateFieldTable( ea_t table, uint32_t count, bool enumTable ) const;
		void ReadFields( FbType& type, ea_t table, bool enumTable );
		void ReadKindData( FbType& type );
		void LinkInitializers( );
		bool LinkFromReference( size_t index, ea_t reference );
		// Data slots (pointer-sized words) holding one of 'wanted'.
		std::unordered_map<ea_t, ea_t> PointerSlots( const std::unordered_map<ea_t, size_t>& wanted ) const;
		void ResolvePointerSlots( );
		void Finalize( );
		ea_t ResolveSlot( ea_t slot, bool* fromStore = nullptr );
		bool IsCandidateDataSegment( const SegmentRange& seg ) const;

		Layout m_Layout;
		TargetInfo m_Target;
		Reader m_Reader;
		LoadStats m_Stats;
		LoadMode m_Mode = LoadMode::Auto;
		ea_t m_ListHead = BADADDR;

		std::vector<FbType> m_Types;
		std::vector<std::string> m_UniqueNames;
		std::unordered_map<ea_t, int> m_ByData;
		std::unordered_map<ea_t, int> m_ByObject;
		std::unordered_map<std::string, int> m_ByName;
		std::unordered_map<ea_t, bool> m_ModuleOk;
		PpcTocMap m_Tocs;
	};
}
