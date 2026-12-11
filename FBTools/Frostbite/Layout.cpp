#include "Layout.h"

#include "../Core/Util.h"

namespace fbt
{
	const char* ToString( BasicType type )
	{
		switch ( type )
		{
		case BasicType::Void: return "Void";
		case BasicType::DbObject: return "DbObject";
		case BasicType::ValueType: return "ValueType";
		case BasicType::Class: return "Class";
		case BasicType::Array: return "Array";
		case BasicType::FixedArray: return "FixedArray";
		case BasicType::String: return "String";
		case BasicType::CString: return "CString";
		case BasicType::Enum: return "Enum";
		case BasicType::FileRef: return "FileRef";
		case BasicType::Boolean: return "Boolean";
		case BasicType::Char: return "Char";
		case BasicType::Int8: return "Int8";
		case BasicType::Uint8: return "Uint8";
		case BasicType::Int16: return "Int16";
		case BasicType::Uint16: return "Uint16";
		case BasicType::Int32: return "Int32";
		case BasicType::Uint32: return "Uint32";
		case BasicType::Int64: return "Int64";
		case BasicType::Uint64: return "Uint64";
		case BasicType::Int128: return "Int128";
		case BasicType::Uint128: return "Uint128";
		case BasicType::Float32: return "Float32";
		case BasicType::Float64: return "Float64";
		case BasicType::Guid: return "Guid";
		case BasicType::Sha1: return "SHA1";
		case BasicType::ResourceRef: return "ResourceRef";
		case BasicType::Pointer: return "Pointer";
		case BasicType::Slob: return "Slob";
		case BasicType::StaticMethod: return "StaticMethod";
		case BasicType::ClassMethod: return "ClassMethod";
		case BasicType::MetaClass: return "MetaClass";
		case BasicType::Action: return "Action";
		case BasicType::TypeRef: return "TypeRef";
		case BasicType::BoxedValueRef: return "BoxedValueRef";
		default: return "Unknown";
		}
	}

	const char* ToString( TypeKind kind )
	{
		switch ( kind )
		{
		case TypeKind::Class: return "class";
		case TypeKind::ValueType: return "valuetype";
		case TypeKind::Enum: return "enum";
		case TypeKind::Primitive: return "primitive";
		case TypeKind::Array: return "array";
		case TypeKind::Action: return "action";
		default: return "unknown";
		}
	}

	std::vector<FbVersion> AllVersions( )
	{
		return { FbVersion::Fb1_5, FbVersion::Fb2, FbVersion::Fb2013, FbVersion::Fb2014, FbVersion::Fb2018, FbVersion::Fb2019 };
	}

	const char* VersionId( FbVersion version )
	{
		switch ( version )
		{
		case FbVersion::Fb1_5: return "fb1.5";
		case FbVersion::Fb2: return "fb2";
		case FbVersion::Fb2013: return "fb2013";
		case FbVersion::Fb2014: return "fb2014";
		case FbVersion::Fb2018: return "fb2018";
		case FbVersion::Fb2019: return "fb2019";
		default: return "unknown";
		}
	}

	FbVersion VersionFromId( const std::string& id )
	{
		std::string Id = Lower( id );

		for ( auto Version : AllVersions( ) )
		{
			if ( Id == VersionId( Version ) )
				return Version;
		}

		if ( Id == "fb15" || Id == "bc2" || Id == "bfbc2" )
			return FbVersion::Fb1_5;
		if ( Id == "bf3" )
			return FbVersion::Fb2;
		if ( Id == "bf4" )
			return FbVersion::Fb2013;
		if ( Id == "bf1" || Id == "fb2014.4" )
			return FbVersion::Fb2014;
		if ( Id == "bfv" )
			return FbVersion::Fb2018;

		return FbVersion::Unknown;
	}

	std::string Layout::Describe( ) const
	{
		return std::string( m_Name ) + " [" + m_Id + "], " + std::to_string( m_PtrSize * 8 ) + "-bit pointers" + ( m_Tested ? "" : " (untested layout)" );
	}

	namespace
	{
		int AlignUp( int value, int alignment )
		{
			return ( value + alignment - 1 ) / alignment * alignment;
		}

		// dice::TypeCode::BasicTypesEnum (BFBC2 PC PDB).
		std::vector<BasicType> Fb15Codes( )
		{
			using B = BasicType;
			return {
				B::Void, B::DbObject /*kVariant*/, B::ValueType, B::Class, B::Array, B::FixedArray, B::Slob,
				B::Boolean, B::Char, B::Int8, B::Uint8, B::Int16, B::Uint16, B::Int32, B::Uint32, B::Int64,
				B::Uint64, B::Float32, B::Float64, B::Int128, B::Uint128, B::String, B::Pointer, B::Enum,
				B::Guid, B::StaticMethod, B::ClassMethod, B::FileRef, B::MetaClass,
			};
		}

		// fb::BasicTypesEnum (FB2 .. FB2019).
		std::vector<BasicType> Fb2Codes( )
		{
			using B = BasicType;
			return {
				B::Void, B::DbObject, B::ValueType, B::Class, B::Array, B::FixedArray, B::String, B::CString,
				B::Enum, B::FileRef, B::Boolean, B::Int8, B::Uint8, B::Int16, B::Uint16, B::Int32, B::Uint32,
				B::Int64, B::Uint64, B::Float32, B::Float64, B::Guid, B::Sha1, B::ResourceRef, B::Action,
				B::TypeRef, B::BoxedValueRef,
			};
		}

		void BuildFb15( int P, Layout& L )
		{
			// Layout from the Battlefield: Bad Company 2 PC PDB (dice::TypeInfo,
			// dice::MemberInfo::MemberInfoData, ...), verified identical on the
			// PS3 1.05 PPU image (big-endian, 32-bit pointers).
			L.m_Name = "Frostbite 1.5 (Bad Company 2)";
			L.m_Namespace = "dice";
			L.m_Tested = P == 4;
			L.m_Codes = Fb15Codes( );

			// MemberInfo { vtable; const void* m_infoData; }
			// TypeInfo : MemberInfo { TypeInfo* m_pNext; u16 m_uRuntimeId; }
			L.m_ObjData = P;
			L.m_ObjNext = 2 * P;

			// TypeInfoData { name; flags; u16 totalSize; ModuleInfo* module;
			//                u8 alignment, fieldCount, version, pad;
			//                u32 marshaledSize; AttributeSpec* attributes; }
			L.m_RecName = 0;
			L.m_Flags = P;
			L.m_Size = P + 2;
			L.m_Module = 2 * P;
			L.m_Alignment = 3 * P;
			L.m_FieldCount = 3 * P + 1;
			L.m_TypeDataSize = AlignUp( 3 * P + 8, P ) + P;
			L.m_RecName = 0;

			// ClassInfo(const TypeInfoData*, ClassInfo* super, createFun, const FieldInfoData*)
			L.m_ClassSource = ClassDataSource::ConstructorArgs;
			// ClassInfo object: TypeInfo (4P) + factory, super, firstInstance,
			// u16 classId, u16 lastSubClassId, u32 instanceCount, fields ...
			L.m_ObjClassSuper = 5 * P;
			L.m_ObjClassFields = AlignUp( 7 * P + 8, P );

			// ValueTypeInfoData / EnumTypeInfoData / ArrayTypeInfoData: TypeInfoData + one pointer.
			L.m_ValueFields = L.m_TypeDataSize;
			L.m_EnumFields = L.m_TypeDataSize;
			L.m_ArrayElement = L.m_TypeDataSize;

			// FieldInfoData { name; flags; u16 arraySize; TypeInfo* fieldType;
			//                 TypeInfo* secondaryType; u32 fieldOffset; AttributeSpec* attributes; }
			L.m_FieldName = 0;
			L.m_FieldFlags = P;
			L.m_FieldArraySize = P + 2;
			L.m_FieldType = 2 * P;
			L.m_FieldSecondaryType = 3 * P;
			L.m_FieldOffset = 4 * P;
			L.m_FieldOffsetWidth = 4;
			L.m_FieldStride = AlignUp( 4 * P + 4, P ) + P;
			// Enum values are stored in fieldOffset.
			L.m_EnumValue = 4 * P;
			L.m_EnumValueWidth = 4;
		}

		// Shared by FB2 / FB2013 / FB2014 (upstream FBTools SDK headers).
		void BuildFb2Common( int P, Layout& L )
		{
			L.m_Codes = Fb2Codes( );

			// MemberInfo { MemberInfoData* m_pData; }
			// TypeInfo : MemberInfo { TypeInfo* m_pNext; u16 runtimeId; u16 flags; }
			L.m_ObjData = 0;
			L.m_ObjNext = P;

			L.m_RecName = 0;
			L.m_Flags = P;
			L.m_Size = P + 2;
			L.m_Module = 2 * P;
			L.m_Alignment = 3 * P;
			L.m_FieldCount = 3 * P + 1;
			L.m_TypeDataSize = 4 * P;

			L.m_ClassSource = ClassDataSource::StaticData;
			L.m_ClassSuper = 4 * P;
			L.m_ClassCreate = 5 * P;
			L.m_ClassFields = 6 * P;
			L.m_ObjClassSuper = 3 * P;
			L.m_ObjClassDefault = 4 * P;

			L.m_ValueDefault = 4 * P;
			L.m_ValueFields = 5 * P;
			L.m_EnumFields = 4 * P;

			// FieldInfoData : MemberInfoData { u16 fieldOffset; union { TypeInfo* type; u32 value; } }
			L.m_FieldName = 0;
			L.m_FieldFlags = P;
			L.m_FieldOffset = P + 2;
			L.m_FieldOffsetWidth = 2;
			L.m_FieldType = 2 * P;
			L.m_FieldStride = 3 * P;
			L.m_EnumValue = 2 * P;
			L.m_EnumValueWidth = 4;
		}

		void BuildFb2018( int P, Layout& L )
		{
			L.m_Codes = Fb2Codes( );
			L.m_CategoryMask = 7;
			L.m_CodeShift = 5;

			// TypeInfo { m_pData; m_pNext; u8 sha1[0x20]; u16 runtimeId; u16 flags; }
			L.m_ObjData = 0;
			L.m_ObjNext = P;

			// TypeInfoData { name; flags; u16 size; module; arrayType; u16 alignment; u16 fieldCount; }
			L.m_RecName = 0;
			L.m_Flags = P;
			L.m_Size = P + 2;
			L.m_Module = 2 * P;
			L.m_Alignment = 4 * P;
			L.m_AlignmentWidth = 2;
			L.m_FieldCount = 4 * P + 2;
			L.m_FieldCountWidth = 2;
			L.m_TypeDataSize = 5 * P;

			L.m_ClassSource = ClassDataSource::StaticData;
			L.m_ClassSuper = 5 * P;
			L.m_ClassFields = 6 * P;
			L.m_ClassCreate = 7 * P;
			L.m_ObjClassSuper = 7 * P;
			L.m_ObjClassDefault = 8 * P;

			// create, copy, unk, copy2, defaultValue, fields
			L.m_ValueDefault = 9 * P;
			L.m_ValueFields = 10 * P;
			L.m_EnumFields = 5 * P;

			// ActionTypeInfoData: five function pointers, then the parameters.
			L.m_ActionFields = 10 * P;
			L.m_ActionParamStride = 4 * P;
			L.m_ActionParamType = P;

			L.m_FieldName = 0;
			L.m_FieldFlags = P;
			L.m_FieldOffset = P + 2;
			L.m_FieldOffsetWidth = 2;
			L.m_FieldType = 2 * P;
			L.m_FieldStride = 3 * P;
			L.m_EnumValue = 2 * P;
		}

		void BuildFb2019( int P, Layout& L )
		{
			// FIFA 20 (upstream fb2019 headers, 64-bit only, untested here).
			L.m_Codes = Fb2Codes( );
			L.m_CategoryMask = 7;
			L.m_CodeShift = 5;

			L.m_ObjData = 0;
			L.m_ObjNext = P;

			// MemberInfoData { name; u32 hash; u16 flags; } TypeInfoData { ...; u16 size; u8 md5[16]; module; arrayType; u16 align; u16 fieldCount; }
			L.m_RecName = 0;
			L.m_Flags = P + 4;
			L.m_Size = P + 6;
			L.m_Module = 2 * P + 0x10;
			L.m_Alignment = 4 * P + 0x10;
			L.m_AlignmentWidth = 2;
			L.m_FieldCount = 4 * P + 0x12;
			L.m_FieldCountWidth = 2;
			L.m_TypeDataSize = 5 * P + 0x10;

			L.m_ClassSource = ClassDataSource::StaticData;
			L.m_ClassSuper = L.m_TypeDataSize;
			L.m_ClassFields = L.m_TypeDataSize + P;
			L.m_ObjClassSuper = 3 * P + 0x10;
			L.m_ObjClassDefault = 4 * P + 0x10;

			L.m_ValueDefault = L.m_TypeDataSize + 5 * P;
			L.m_ValueFields = L.m_TypeDataSize + 6 * P;
			L.m_EnumFields = L.m_TypeDataSize;

			L.m_FieldName = 0;
			L.m_FieldFlags = P + 4;
			L.m_FieldOffset = P + 6;
			L.m_FieldOffsetWidth = 2;
			L.m_FieldType = 2 * P;
			L.m_FieldStride = 3 * P;
			L.m_EnumValue = 2 * P;
		}
	}

	bool BuildLayout( FbVersion version, int ptrSize, Layout& out )
	{
		if ( ptrSize != 4 && ptrSize != 8 )
			return false;

		Layout L;
		L.m_Version = version;
		L.m_Id = VersionId( version );
		L.m_PtrSize = ptrSize;

		switch ( version )
		{
		case FbVersion::Fb1_5:
			BuildFb15( ptrSize, L );
			break;

		case FbVersion::Fb2:
			BuildFb2Common( ptrSize, L );
			L.m_Name = "Frostbite 2 (Battlefield 3)";
			L.m_Tested = ptrSize == 4; // upstream: bf3 release (32-bit)
			break;

		case FbVersion::Fb2013:
			BuildFb2Common( ptrSize, L );
			L.m_Name = "Frostbite 2013 (Battlefield 4)";
			L.m_Tested = ptrSize == 8; // upstream: bf4 (64-bit)
			break;

		case FbVersion::Fb2014:
			BuildFb2Common( ptrSize, L );
			L.m_Name = "Frostbite 2014.4 (Battlefield 1)";
			// u16 alignment and u16 fieldCount
			L.m_AlignmentWidth = 2;
			L.m_FieldCount = 3 * ptrSize + 2;
			L.m_FieldCountWidth = 2;
			L.m_Tested = ptrSize == 8;
			break;

		case FbVersion::Fb2018:
			BuildFb2018( ptrSize, L );
			L.m_Name = "Frostbite 2018 (Battlefield V)";
			L.m_Tested = ptrSize == 8;
			break;

		case FbVersion::Fb2019:
			BuildFb2019( ptrSize, L );
			L.m_Name = "Frostbite 2019 (FIFA 20)";
			L.m_Tested = false;
			break;

		default:
			return false;
		}

		out = L;
		return true;
	}
}
