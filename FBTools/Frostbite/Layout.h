#pragma once

// Frostbite reflection layouts.
//
// Each supported engine generation is described by a Layout: byte offsets of
// the fields FBTools needs inside the reflection records, as a function of the
// target pointer size. Adding a platform or engine (for example PS3 BF3, which
// is Frostbite 2 with 32-bit big-endian pointers) is a matter of adding or
// reusing a row here - the readers never cast raw memory to host structs.
//
// Offsets are bytes; -1 means "not present in this layout".

#include <cstdint>
#include <string>
#include <vector>

namespace fbt
{
	enum class FbVersion
	{
		Unknown,
		Fb1_5,   // Battlefield: Bad Company 2 (2010), namespace dice::
		Fb2,     // Battlefield 3
		Fb2013,  // Battlefield 4
		Fb2014,  // Battlefield 1 / MEC (fb2014.4 layout)
		Fb2018,  // Battlefield V
		Fb2019,  // FIFA 20 (layout from upstream SDK headers, untested)
	};

	// Engine-independent basic type, used by the dumpers and local types.
	enum class BasicType
	{
		Unknown,
		Void,
		DbObject,     // FB2+: DbObject, FB1.5: Variant
		ValueType,
		Class,
		Array,
		FixedArray,
		String,       // FB2+: inline string / FB1.5: dice::String (char*)
		CString,
		Enum,
		FileRef,
		Boolean,
		Char,
		Int8,
		Uint8,
		Int16,
		Uint16,
		Int32,
		Uint32,
		Int64,
		Uint64,
		Int128,
		Uint128,
		Float32,
		Float64,
		Guid,
		Sha1,
		ResourceRef,
		Pointer,
		Slob,
		StaticMethod,
		ClassMethod,
		MetaClass,
		Action,
		TypeRef,
		BoxedValueRef,
	};

	const char* ToString( BasicType type );

	enum class TypeKind
	{
		Unknown,
		Class,
		ValueType,
		Enum,
		Primitive,
		Array,
		Action,
	};

	const char* ToString( TypeKind kind );

	// Where to find a ClassInfo's super class and field table.
	enum class ClassDataSource
	{
		StaticData,     // in ClassInfoData (FB2 and later)
		ConstructorArgs // only passed to ClassInfo::ClassInfo (FB1.5)
	};

	struct Layout
	{
		FbVersion m_Version = FbVersion::Unknown;
		const char* m_Id = "";          // short id used by options ("fb1.5")
		const char* m_Name = "";        // display name
		const char* m_Namespace = "fb"; // C++ namespace of reflected types
		int m_PtrSize = 8;
		bool m_Tested = false;          // verified against a real binary

		// MemberInfoFlags decoding.
		int m_MemberTypeMask = 3;
		int m_CategoryShift = 2;
		int m_CategoryMask = 3;
		int m_CodeShift = 4;
		int m_CodeMask = 0x1F;
		int m_MemberTypeTypeInfo = 1;   // member type of TypeInfo records
		int m_MemberTypeField = 0;

		// TypeCategory values.
		int m_CatClass = 1;
		int m_CatValueType = 2;
		int m_CatPrimitive = 3;

		// Raw type code -> BasicType.
		std::vector<BasicType> m_Codes;

		// TypeInfo runtime object.
		int m_ObjData = 0;   // MemberInfo::m_infoData
		int m_ObjNext = -1;  // TypeInfo::m_pNext (global list)

		// MemberInfoData / TypeInfoData.
		int m_RecName = 0;
		int m_Flags = -1;
		int m_Size = -1;
		int m_SizeWidth = 2;
		int m_Module = -1;
		int m_Alignment = -1;
		int m_AlignmentWidth = 1;
		int m_FieldCount = -1;
		int m_FieldCountWidth = 1;
		int m_TypeDataSize = 0; // size of TypeInfoData (start of derived data)

		// ModuleInfo.
		int m_ModuleName = 0;

		// ClassInfo.
		ClassDataSource m_ClassSource = ClassDataSource::StaticData;
		int m_ClassSuper = -1;       // ClassInfoData::super (ClassInfo object)
		int m_ClassFields = -1;      // ClassInfoData::fields
		int m_ClassCreate = -1;      // ClassInfoData::createFunction
		int m_ObjClassSuper = -1;    // ClassInfo object: super (runtime)
		int m_ObjClassFields = -1;   // ClassInfo object: fields (runtime)
		int m_ObjClassDefault = -1;  // ClassInfo object: default instance (runtime)
		// ClassInfo::ClassInfo(this, data, super, create, fields) argument slots
		int m_CtorArgData = 1;
		int m_CtorArgSuper = 2;
		int m_CtorArgCreate = 3;
		int m_CtorArgFields = 4;

		// ValueTypeInfoData.
		int m_ValueDefault = -1;
		int m_ValueFields = -1;

		// EnumTypeInfoData.
		int m_EnumFields = -1;

		// ArrayTypeInfoData.
		int m_ArrayElement = -1;

		// ActionTypeInfoData (FB2018+).
		int m_ActionFields = -1;
		int m_ActionParamStride = 0;
		int m_ActionParamType = -1;

		// FieldInfoData.
		int m_FieldStride = 0;
		int m_FieldName = 0;
		int m_FieldFlags = -1;
		int m_FieldOffset = -1;
		int m_FieldOffsetWidth = 2;
		int m_FieldType = -1;
		int m_FieldSecondaryType = -1;  // FB1.5: element type of arrays
		int m_FieldArraySize = -1;
		int m_EnumValue = -1;
		int m_EnumValueWidth = 4;

		BasicType CodeToBasic( int code ) const
		{
			if ( code < 0 || static_cast< size_t >( code ) >= m_Codes.size( ) )
				return BasicType::Unknown;
			return m_Codes[static_cast< size_t >( code )];
		}

		int MemberType( uint16_t flags ) const { return flags & m_MemberTypeMask; }
		int Category( uint16_t flags ) const { return ( flags >> m_CategoryShift ) & m_CategoryMask; }
		int Code( uint16_t flags ) const { return ( flags >> m_CodeShift ) & m_CodeMask; }

		std::string Describe( ) const;
	};

	// Builds the layout of 'version' for a target with 'ptrSize'-byte pointers.
	bool BuildLayout( FbVersion version, int ptrSize, Layout& out );

	std::vector<FbVersion> AllVersions( );
	const char* VersionId( FbVersion version );
	FbVersion VersionFromId( const std::string& id );
}
