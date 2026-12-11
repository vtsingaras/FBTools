#include "TypeDb.h"

#include <algorithm>
#include <unordered_set>

#include <ida.hpp>
#include <bytes.hpp>
#include <funcs.hpp>
#include <kernwin.hpp>

#include "../Core/Analysis.h"
#include "../Core/Util.h"

namespace fbt
{
	namespace
	{
		// Hard limits for every walk over target memory.
		constexpr size_t kMaxTypes = 200000;
		constexpr uint32_t kMaxFields = 0xFFFF;
		constexpr size_t kMaxNameLength = 256;

		bool IsTypeNameChar( char c )
		{
			return IsIdentChar( c ) || c == ':' || c == '<' || c == '>' || c == ',' || c == ' ' || c == '*' || c == '&';
		}

		bool IsPlausibleTypeName( const std::string& name )
		{
			if ( name.empty( ) || !IsIdentStart( name[0] ) )
				return false;

			for ( char c : name )
			{
				if ( !IsTypeNameChar( c ) )
					return false;
			}
			return true;
		}

		bool IsPlausibleFieldName( const std::string& name )
		{
			if ( name.empty( ) )
				return false;

			for ( char c : name )
			{
				if ( !IsTypeNameChar( c ) && c != '.' && c != '-' && c != '[' && c != ']' )
					return false;
			}
			return true;
		}
	}

	std::string LoadStats::Summary( ) const
	{
		char Buffer[1024];
		qsnprintf( Buffer, sizeof( Buffer ),
				   "types=%zu (classes=%zu valuetypes=%zu enums=%zu primitives=%zu arrays=%zu actions=%zu other=%zu) "
				   "fields=%zu enumValues=%zu objectsMapped=%zu supers=%zu/%zu fieldTypesResolved=%zu (fromStores=%zu) unresolved=%zu classesMissingFieldTable=%zu",
				   m_Records, m_Classes, m_ValueTypes, m_Enums, m_Primitives, m_Arrays, m_Actions, m_Other,
				   m_Fields, m_EnumValues, m_ObjectsMapped, m_SupersResolved, m_ClassesWithSuper,
				   m_FieldTypesResolved, m_FieldTypesFromStores, m_FieldTypesUnresolved, m_ClassesMissingFields );
		return Buffer;
	}

	TypeDb::TypeDb( const Layout& layout, const TargetInfo& target )
		: m_Layout( layout )
		, m_Target( target )
		, m_Reader( target )
	{
	}

	const FbType* TypeDb::ByObject( ea_t object ) const
	{
		auto It = m_ByObject.find( object );
		return It == m_ByObject.end( ) ? nullptr : &m_Types[static_cast< size_t >( It->second )];
	}

	const FbType* TypeDb::ByData( ea_t data ) const
	{
		auto It = m_ByData.find( data );
		return It == m_ByData.end( ) ? nullptr : &m_Types[static_cast< size_t >( It->second )];
	}

	const FbType* TypeDb::ByName( const std::string& name ) const
	{
		auto It = m_ByName.find( name );
		return It == m_ByName.end( ) ? nullptr : &m_Types[static_cast< size_t >( It->second )];
	}

	int TypeDb::IndexOf( const FbType* type ) const
	{
		if ( !type || m_Types.empty( ) || type < &m_Types.front( ) || type > &m_Types.back( ) )
			return -1;
		return static_cast< int >( type - &m_Types.front( ) );
	}

	bool TypeDb::IsCandidateDataSegment( const SegmentRange& seg ) const
	{
		return !seg.m_IsCode && !seg.m_IsBss && !seg.m_IsExtern;
	}

	bool TypeDb::ParseRecord( ea_t data, FbType& out, bool strict )
	{
		const Layout& L = m_Layout;
		const Reader& R = m_Reader;

		if ( !R.IsReadable( data, static_cast< size_t >( L.m_TypeDataSize ) ) )
			return false;

		uint16_t Flags = 0;
		if ( !R.ReadU16( data + static_cast< ea_t >( L.m_Flags ), Flags ) )
			return false;

		if ( L.MemberType( Flags ) != L.m_MemberTypeTypeInfo )
			return false;

		ea_t NamePtr = 0;
		std::string Name;
		if ( !R.ReadPtr( data + static_cast< ea_t >( L.m_RecName ), NamePtr ) ||
			 !R.ReadCString( NamePtr, Name, kMaxNameLength ) ||
			 !IsPlausibleTypeName( Name ) )
			return false;

		ea_t Module = 0;
		if ( L.m_Module >= 0 && !R.ReadPtr( data + static_cast< ea_t >( L.m_Module ), Module ) )
			return false;

		std::string ModuleName;
		if ( Module != 0 )
		{
			auto Cached = m_ModuleOk.find( Module );
			bool Ok;
			ea_t ModuleNamePtr = 0;

			if ( Cached != m_ModuleOk.end( ) )
				Ok = Cached->second;
			else
			{
				std::string Tmp;
				Ok = R.ReadPtr( Module + static_cast< ea_t >( L.m_ModuleName ), ModuleNamePtr ) &&
					R.ReadCString( ModuleNamePtr, Tmp, kMaxNameLength ) && IsPlausibleTypeName( Tmp );
				m_ModuleOk[Module] = Ok;
			}

			if ( !Ok )
				return false;

			if ( R.ReadPtr( Module + static_cast< ea_t >( L.m_ModuleName ), ModuleNamePtr ) )
				R.ReadCString( ModuleNamePtr, ModuleName, kMaxNameLength );
		}
		else if ( strict )
			return false;

		uint64_t Size = 0, Alignment = 0, FieldCount = 0;
		if ( L.m_Size >= 0 && !R.ReadUint( data + static_cast< ea_t >( L.m_Size ), L.m_SizeWidth, Size ) )
			return false;
		if ( L.m_Alignment >= 0 && !R.ReadUint( data + static_cast< ea_t >( L.m_Alignment ), L.m_AlignmentWidth, Alignment ) )
			return false;
		if ( L.m_FieldCount >= 0 && !R.ReadUint( data + static_cast< ea_t >( L.m_FieldCount ), L.m_FieldCountWidth, FieldCount ) )
			return false;

		// Alignment is a power of two (or zero for some FB1.5 classes).
		if ( strict && Alignment != 0 && ( Alignment & ( Alignment - 1 ) ) != 0 )
			return false;
		if ( strict && Alignment > 0x100 )
			return false;

		out = FbType( );
		out.m_Name = Name;
		out.m_Data = data;
		out.m_Flags = Flags;
		out.m_Category = L.Category( Flags );
		out.m_Code = L.Code( Flags );
		out.m_Basic = L.CodeToBasic( out.m_Code );
		out.m_Size = static_cast< uint32_t >( Size );
		out.m_Alignment = static_cast< uint32_t >( Alignment );
		out.m_FieldCount = static_cast< uint32_t >( std::min<uint64_t>( FieldCount, kMaxFields ) );
		out.m_ModuleEa = Module ? Module : BADADDR;
		out.m_Module = ModuleName;

		switch ( out.m_Basic )
		{
		case BasicType::Class: out.m_Kind = TypeKind::Class; break;
		case BasicType::ValueType: out.m_Kind = TypeKind::ValueType; break;
		case BasicType::Enum: out.m_Kind = TypeKind::Enum; break;
		case BasicType::Array:
		case BasicType::FixedArray: out.m_Kind = TypeKind::Array; break;
		case BasicType::Action: out.m_Kind = TypeKind::Action; break;
		default:
			if ( out.m_Category == L.m_CatPrimitive )
				out.m_Kind = TypeKind::Primitive;
			else
				out.m_Kind = TypeKind::Unknown;
			break;
		}

		return true;
	}

	bool TypeDb::ValidateFieldTable( ea_t table, uint32_t count, bool enumTable ) const
	{
		const Layout& L = m_Layout;
		const Reader& R = m_Reader;

		if ( count == 0 )
			return true;
		if ( L.m_FieldStride <= 0 || !R.IsDataPointer( table ) )
			return false;
		if ( !R.IsReadable( table, static_cast< size_t >( L.m_FieldStride ) * count ) )
			return false;

		uint32_t Check = std::min<uint32_t>( count, 4 );
		for ( uint32_t i = 0; i < Check; i++ )
		{
			ea_t Entry = table + static_cast< ea_t >( i ) * static_cast< ea_t >( L.m_FieldStride );
			ea_t NamePtr = 0;
			std::string Name;

			if ( !R.ReadPtr( Entry + static_cast< ea_t >( L.m_FieldName ), NamePtr ) ||
				 !R.ReadCString( NamePtr, Name, kMaxNameLength ) ||
				 !IsPlausibleFieldName( Name ) )
				return false;

			if ( L.m_FieldFlags >= 0 )
			{
				uint16_t Flags = 0;
				if ( !R.ReadU16( Entry + static_cast< ea_t >( L.m_FieldFlags ), Flags ) )
					return false;
				if ( !enumTable && L.MemberType( Flags ) != L.m_MemberTypeField )
					return false;
			}
		}
		return true;
	}

	void TypeDb::ReadFields( FbType& type, ea_t table, bool enumTable )
	{
		const Layout& L = m_Layout;
		const Reader& R = m_Reader;

		type.m_Fields.clear( );
		type.m_FieldsEa = table;

		if ( type.m_FieldCount == 0 || !ValidateFieldTable( table, type.m_FieldCount, enumTable ) )
			return;

		for ( uint32_t i = 0; i < type.m_FieldCount; i++ )
		{
			ea_t Entry = table + static_cast< ea_t >( i ) * static_cast< ea_t >( L.m_FieldStride );
			FbField Field;
			Field.m_Record = Entry;

			ea_t NamePtr = 0;
			if ( !R.ReadPtr( Entry + static_cast< ea_t >( L.m_FieldName ), NamePtr ) ||
				 !R.ReadCString( NamePtr, Field.m_Name, kMaxNameLength ) )
				break; // table ends or is corrupt; keep what we have

			if ( L.m_FieldFlags >= 0 )
			{
				R.ReadU16( Entry + static_cast< ea_t >( L.m_FieldFlags ), Field.m_Flags );
				Field.m_FlagType = L.CodeToBasic( L.Code( Field.m_Flags ) );
			}

			if ( enumTable )
			{
				uint64_t Value = 0;
				if ( L.m_EnumValue >= 0 )
					R.ReadUint( Entry + static_cast< ea_t >( L.m_EnumValue ), L.m_EnumValueWidth, Value );
				// Sign-extend: enum values are signed 32-bit.
				if ( L.m_EnumValueWidth == 4 )
					Field.m_EnumValue = static_cast< int32_t >( static_cast< uint32_t >( Value ) );
				else
					Field.m_EnumValue = static_cast< int64_t >( Value );
				Field.m_Offset = static_cast< uint32_t >( Value );
			}
			else
			{
				uint64_t Offset = 0;
				if ( L.m_FieldOffset >= 0 )
					R.ReadUint( Entry + static_cast< ea_t >( L.m_FieldOffset ), L.m_FieldOffsetWidth, Offset );
				Field.m_Offset = static_cast< uint32_t >( Offset );

				ea_t TypeObj = 0;
				if ( L.m_FieldType >= 0 && R.ReadPtr( Entry + static_cast< ea_t >( L.m_FieldType ), TypeObj ) && TypeObj )
					Field.m_TypeObject = TypeObj;

				ea_t Secondary = 0;
				if ( L.m_FieldSecondaryType >= 0 && R.ReadPtr( Entry + static_cast< ea_t >( L.m_FieldSecondaryType ), Secondary ) && Secondary )
					Field.m_SecondaryObject = Secondary;

				uint16_t ArraySize = 0;
				if ( L.m_FieldArraySize >= 0 && R.ReadU16( Entry + static_cast< ea_t >( L.m_FieldArraySize ), ArraySize ) )
					Field.m_ArraySize = ArraySize;
			}

			type.m_Fields.push_back( Field );
		}
	}

	void TypeDb::ReadKindData( FbType& type )
	{
		const Layout& L = m_Layout;
		const Reader& R = m_Reader;
		ea_t Data = type.m_Data;

		auto ReadPtrAt = [&]( int offset ) -> ea_t
		{
			ea_t Value = 0;
			if ( offset < 0 || !R.ReadPtr( Data + static_cast< ea_t >( offset ), Value ) || Value == 0 )
				return BADADDR;
			return Value;
		};

		switch ( type.m_Kind )
		{
		case TypeKind::ValueType:
			type.m_DefaultInstance = ReadPtrAt( L.m_ValueDefault );
			ReadFields( type, ReadPtrAt( L.m_ValueFields ), false );
			break;

		case TypeKind::Enum:
			ReadFields( type, ReadPtrAt( L.m_EnumFields ), true );
			break;

		case TypeKind::Array:
			type.m_ElementObject = ReadPtrAt( L.m_ArrayElement );
			break;

		case TypeKind::Class:
			if ( L.m_ClassSource == ClassDataSource::StaticData )
			{
				type.m_SuperObject = ReadPtrAt( L.m_ClassSuper );
				type.m_CreateFunction = ReadPtrAt( L.m_ClassCreate );
				ReadFields( type, ReadPtrAt( L.m_ClassFields ), false );
			}
			break;

		case TypeKind::Action:
			// Action parameters have their own record layout; only the
			// function table is located here.
			type.m_FieldsEa = ReadPtrAt( L.m_ActionFields );
			break;

		default:
			break;
		}
	}

	size_t TypeDb::ScoreLayout( size_t maxRecords, size_t* validatedFieldTables )
	{
		const Layout& L = m_Layout;
		const int Step = L.m_PtrSize;
		size_t Records = 0, Tables = 0;

		for ( const auto& Seg : m_Reader.Segments( ) )
		{
			if ( !IsCandidateDataSegment( Seg ) )
				continue;

			size_t SegSize = static_cast< size_t >( Seg.m_End - Seg.m_Start );
			if ( SegSize < static_cast< size_t >( L.m_TypeDataSize ) )
				continue;

			std::vector<uint8_t> Buffer( SegSize );
			if ( get_bytes( Buffer.data( ), static_cast< ssize_t >( SegSize ), Seg.m_Start, GMB_READALL ) <= 0 )
				continue;

			ea_t Base = Seg.m_Start;
			size_t First = static_cast< size_t >( ( Step - static_cast< int >( Base % static_cast< ea_t >( Step ) ) ) % Step );

			for ( size_t Off = First; Off + static_cast< size_t >( L.m_TypeDataSize ) <= SegSize; Off += static_cast< size_t >( Step ) )
			{
				const uint8_t* p = Buffer.data( ) + Off;
				uint16_t Flags = static_cast< uint16_t >( m_Reader.Decode( p + L.m_Flags, 2 ) );
				if ( L.MemberType( Flags ) != L.m_MemberTypeTypeInfo )
					continue;

				ea_t NamePtr = static_cast< ea_t >( m_Reader.Decode( p + L.m_RecName, Step ) );
				ea_t Module = L.m_Module >= 0 ? static_cast< ea_t >( m_Reader.Decode( p + L.m_Module, Step ) ) : 0;
				if ( !m_Reader.IsDataPointer( NamePtr ) || !m_Reader.IsDataPointer( Module ) )
					continue;

				FbType Type;
				if ( !ParseRecord( Base + Off, Type, true ) )
					continue;

				Records++;

				// Field tables are what separates similar layouts (FB1.5 vs FB2
				// with 32-bit pointers share the TypeInfoData prefix).
				if ( Type.m_FieldCount > 0 && ( Type.m_Kind == TypeKind::ValueType || Type.m_Kind == TypeKind::Enum ||
												( Type.m_Kind == TypeKind::Class && L.m_ClassSource == ClassDataSource::StaticData ) ) )
				{
					int Offset = Type.m_Kind == TypeKind::ValueType ? L.m_ValueFields :
						Type.m_Kind == TypeKind::Enum ? L.m_EnumFields : L.m_ClassFields;
					ea_t Table = 0;
					if ( Offset >= 0 && m_Reader.ReadPtr( Type.m_Data + static_cast< ea_t >( Offset ), Table ) &&
						 ValidateFieldTable( Table, Type.m_FieldCount, Type.m_Kind == TypeKind::Enum ) )
						Tables++;
				}

				if ( Records >= maxRecords )
				{
					if ( validatedFieldTables )
						*validatedFieldTables = Tables;
					return Records;
				}
			}
		}

		if ( validatedFieldTables )
			*validatedFieldTables = Tables;
		return Records;
	}

	bool TypeDb::LoadByScan( )
	{
		const Layout& L = m_Layout;
		const int Step = L.m_PtrSize;

		m_Mode = LoadMode::Scan;
		m_Types.clear( );
		m_ByData.clear( );
		m_ByObject.clear( );
		m_Stats = LoadStats( );

		for ( const auto& Seg : m_Reader.Segments( ) )
		{
			if ( !IsCandidateDataSegment( Seg ) )
				continue;

			size_t SegSize = static_cast< size_t >( Seg.m_End - Seg.m_Start );
			if ( SegSize < static_cast< size_t >( L.m_TypeDataSize ) )
				continue;

			std::vector<uint8_t> Buffer( SegSize );
			if ( get_bytes( Buffer.data( ), static_cast< ssize_t >( SegSize ), Seg.m_Start, GMB_READALL ) <= 0 )
				continue;

			ea_t Base = Seg.m_Start;
			size_t First = static_cast< size_t >( ( Step - static_cast< int >( Base % static_cast< ea_t >( Step ) ) ) % Step );

			for ( size_t Off = First; Off + static_cast< size_t >( L.m_TypeDataSize ) <= SegSize; Off += static_cast< size_t >( Step ) )
			{
				const uint8_t* p = Buffer.data( ) + Off;
				uint16_t Flags = static_cast< uint16_t >( m_Reader.Decode( p + L.m_Flags, 2 ) );
				if ( L.MemberType( Flags ) != L.m_MemberTypeTypeInfo )
					continue;

				ea_t NamePtr = static_cast< ea_t >( m_Reader.Decode( p + L.m_RecName, Step ) );
				ea_t Module = L.m_Module >= 0 ? static_cast< ea_t >( m_Reader.Decode( p + L.m_Module, Step ) ) : 0;
				if ( !m_Reader.IsDataPointer( NamePtr ) || !m_Reader.IsDataPointer( Module ) )
					continue;

				FbType Type;
				if ( !ParseRecord( Base + Off, Type, true ) )
					continue;

				if ( m_Types.size( ) >= kMaxTypes )
					break;

				m_ByData[Type.m_Data] = static_cast< int >( m_Types.size( ) );
				m_Types.push_back( std::move( Type ) );

				// Records never overlap.
				Off += static_cast< size_t >( L.m_TypeDataSize ) - static_cast< size_t >( Step );
			}
		}

		for ( auto& Type : m_Types )
			ReadKindData( Type );

		LinkInitializers( );
		ResolvePointerSlots( );
		Finalize( );

		return !m_Types.empty( );
	}

	bool TypeDb::LoadFromList( ea_t listHead )
	{
		const Layout& L = m_Layout;

		m_Mode = LoadMode::List;
		m_ListHead = listHead;
		m_Types.clear( );
		m_ByData.clear( );
		m_ByObject.clear( );
		m_Stats = LoadStats( );

		if ( L.m_ObjNext < 0 )
			return false;

		ea_t Object = 0;
		if ( !m_Reader.ReadPtr( listHead, Object ) )
			return false;

		std::unordered_set<ea_t> Visited;

		while ( Object != 0 && Object != BADADDR && m_Types.size( ) < kMaxTypes )
		{
			if ( !Visited.insert( Object ).second )
			{
				msg( "[FBTools] TypeInfo list cycles at %a; stopping\n", Object );
				break;
			}

			ea_t Data = 0, Next = 0;
			if ( !m_Reader.ReadPtr( Object + static_cast< ea_t >( L.m_ObjData ), Data ) ||
				 !m_Reader.ReadPtr( Object + static_cast< ea_t >( L.m_ObjNext ), Next ) )
			{
				msg( "[FBTools] TypeInfo at %a is not readable; stopping\n", Object );
				break;
			}

			FbType Type;
			if ( ParseRecord( Data, Type, false ) && !m_ByData.count( Data ) )
			{
				Type.m_Object = Object;

				if ( Type.m_Kind == TypeKind::Class && L.m_ClassSource == ClassDataSource::ConstructorArgs )
				{
					// FB1.5 runtime ClassInfo keeps super/fields in the object.
					ea_t Super = 0, Fields = 0;
					if ( L.m_ObjClassSuper >= 0 && m_Reader.ReadPtr( Object + static_cast< ea_t >( L.m_ObjClassSuper ), Super ) && Super )
						Type.m_SuperObject = Super;
					if ( L.m_ObjClassFields >= 0 && m_Reader.ReadPtr( Object + static_cast< ea_t >( L.m_ObjClassFields ), Fields ) && Fields )
						ReadFields( Type, Fields, false );
				}
				else
					ReadKindData( Type );

				m_ByData[Data] = static_cast< int >( m_Types.size( ) );
				m_ByObject[Object] = static_cast< int >( m_Types.size( ) );
				m_Types.push_back( std::move( Type ) );
			}
			else
				m_Stats.m_Rejected++;

			Object = Next;
		}

		ResolvePointerSlots( );
		Finalize( );
		return !m_Types.empty( );
	}

	std::unordered_map<ea_t, ea_t> TypeDb::PointerSlots( const std::unordered_map<ea_t, size_t>& wanted ) const
	{
		std::unordered_map<ea_t, ea_t> Slots; // slot -> value
		const int Step = m_Layout.m_PtrSize;

		for ( const auto& Seg : m_Reader.Segments( ) )
		{
			if ( !IsCandidateDataSegment( Seg ) )
				continue;

			size_t Size = static_cast< size_t >( Seg.m_End - Seg.m_Start );
			std::vector<uint8_t> Buffer( Size );
			if ( Size < static_cast< size_t >( Step ) || get_bytes( Buffer.data( ), static_cast< ssize_t >( Size ), Seg.m_Start, GMB_READALL ) <= 0 )
				continue;

			size_t First = static_cast< size_t >( ( Step - static_cast< int >( Seg.m_Start % static_cast< ea_t >( Step ) ) ) % Step );
			for ( size_t Off = First; Off + static_cast< size_t >( Step ) <= Size; Off += static_cast< size_t >( Step ) )
			{
				ea_t Value = static_cast< ea_t >( m_Reader.Decode( Buffer.data( ) + Off, Step ) );
				if ( wanted.count( Value ) )
					Slots.emplace( Seg.m_Start + Off, Value );
			}
		}
		return Slots;
	}

	bool TypeDb::LinkFromReference( size_t index, ea_t reference )
	{
		const Layout& L = m_Layout;
		FbType& Type = m_Types[index];
		const bool ClassArgs = Type.m_Kind == TypeKind::Class && L.m_ClassSource == ClassDataSource::ConstructorArgs;
		const int ArgCount = ClassArgs ? std::max( { 2, L.m_CtorArgData + 1, L.m_CtorArgSuper + 1, L.m_CtorArgCreate + 1, L.m_CtorArgFields + 1 } ) : 2;

		// Initialisers may store many field-type pointers between the argument
		// set-up and the constructor call; the data argument is verified below.
		ea_t Call = FindNextCall( reference, 64 );
		if ( Call == BADADDR )
			return false;

		ea_t Toc = m_Target.IsPpc( ) ? m_Tocs.TocOfFunction( get_func_start( reference ) ) : BADADDR;
		auto Args = ResolveCallArgs( m_Target, Call, ArgCount, &m_Reader, Toc );

		const size_t DataArg = static_cast< size_t >( L.m_CtorArgData );
		if ( Args.size( ) <= DataArg || !Args[DataArg] || static_cast< ea_t >( *Args[DataArg] ) != Type.m_Data || !Args[0] )
			return false;

		ea_t Object = static_cast< ea_t >( *Args[0] );
		if ( !m_Reader.IsMappedPointer( Object ) || Object == Type.m_Data )
			return false;

		if ( Type.m_Object == BADADDR )
		{
			Type.m_Object = Object;
			m_ByObject.emplace( Object, static_cast< int >( index ) );
		}

		if ( ClassArgs )
		{
			auto Arg = [&]( int i ) -> ea_t
			{
				if ( i < 0 || static_cast< size_t >( i ) >= Args.size( ) || !Args[static_cast< size_t >( i )] )
					return BADADDR;
				ea_t Value = static_cast< ea_t >( *Args[static_cast< size_t >( i )] );
				return Value == 0 ? BADADDR : Value;
			};

			ea_t Super = Arg( L.m_CtorArgSuper );
			if ( Super != BADADDR && Super != Object && m_Reader.IsMappedPointer( Super ) && Type.m_SuperObject == BADADDR )
				Type.m_SuperObject = Super;

			ea_t Create = Arg( L.m_CtorArgCreate );
			if ( Create != BADADDR && m_Reader.IsMappedPointer( Create ) && Type.m_CreateFunction == BADADDR )
				Type.m_CreateFunction = Create;

			ea_t Fields = Arg( L.m_CtorArgFields );
			if ( Fields != BADADDR && Type.m_Fields.empty( ) && Type.m_FieldCount > 0 )
				ReadFields( Type, Fields, false );
		}
		return true;
	}

	void TypeDb::LinkInitializers( )
	{
		if ( m_Target.IsPpc( ) )
			m_Tocs.Build( m_Reader );

		std::vector<size_t> Unlinked;

		for ( size_t i = 0; i < m_Types.size( ); i++ )
		{
			if ( ( i % 256 ) == 0 && user_cancelled( ) )
			{
				msg( "[FBTools] Initialiser analysis cancelled\n" );
				return;
			}

			bool Linked = false;
			for ( ea_t Ref : CodeDataRefsTo( m_Types[i].m_Data, 64 ) )
			{
				if ( LinkFromReference( i, Ref ) )
				{
					Linked = true;
					break;
				}
			}
			if ( !Linked )
				Unlinked.push_back( i );
		}

		// PowerPC: the record address may be loaded from a pointer slot - a TOC
		// entry (lwz rX, d(r2)) or a GOT entry of position-independent code.
		if ( Unlinked.empty( ) || !m_Target.IsPpc( ) )
			return;

		std::unordered_map<ea_t, size_t> Wanted; // record -> type index
		for ( size_t i : Unlinked )
			Wanted.emplace( m_Types[i].m_Data, i );

		auto Slots = PointerSlots( Wanted );
		std::unordered_set<size_t> Recovered;

		for ( const auto& [Slot, Record] : Slots )
		{
			size_t Index = Wanted[Record];
			if ( Recovered.count( Index ) )
				continue;
			for ( ea_t Load : PpcFindTocLoads( m_Reader, m_Tocs, Slot, 16 ) )
			{
				if ( LinkFromReference( Index, Load ) )
				{
					Recovered.insert( Index );
					break;
				}
			}
		}
		size_t ViaToc = Recovered.size( );

		std::vector<ea_t> PicSlots;
		for ( const auto& [Slot, Record] : Slots )
		{
			if ( !Recovered.count( Wanted[Record] ) )
				PicSlots.push_back( Slot );
		}

		for ( const auto& [Slot, Loads] : PpcFindPicLoads( m_Reader, m_Tocs, PicSlots ) )
		{
			size_t Index = Wanted[Slots[Slot]];
			for ( ea_t Load : Loads )
			{
				if ( Recovered.count( Index ) )
					break;
				if ( LinkFromReference( Index, Load ) )
					Recovered.insert( Index );
			}
		}

		msg( "[FBTools] Pointer-slot initialisers: %zu of %zu unlinked records recovered (%zu via TOC, %zu via PIC GOT; %zu slots)\n",
			 Recovered.size( ), Unlinked.size( ), ViaToc, Recovered.size( ) - ViaToc, Slots.size( ) );
	}

	ea_t TypeDb::ResolveSlot( ea_t slot, bool* fromStore )
	{
		if ( fromStore )
			*fromStore = false;

		ea_t Value = 0;
		if ( m_Reader.ReadPtr( slot, Value ) && Value != 0 )
			return Value;

		for ( ea_t Store : WritesTo( slot, 8 ) )
		{
			ea_t Toc = m_Target.IsPpc( ) ? m_Tocs.TocOfFunction( get_func_start( Store ) ) : BADADDR;
			auto Stored = ResolveStoredValue( Store, &m_Reader, Toc );
			if ( Stored && *Stored != 0 && m_Reader.IsMappedPointer( static_cast< ea_t >( *Stored ) ) )
			{
				if ( fromStore )
					*fromStore = true;
				return static_cast< ea_t >( *Stored );
			}
		}
		return BADADDR;
	}

	void TypeDb::ResolvePointerSlots( )
	{
		// Some records are completed at runtime (static initialisers store the
		// TypeInfo* into FieldInfoData::fieldType when the referenced type lives
		// in another module). Recover those values from the stores.
		const Layout& L = m_Layout;

		for ( auto& Type : m_Types )
		{
			for ( auto& Field : Type.m_Fields )
			{
				if ( Type.m_Kind == TypeKind::Enum || L.m_FieldType < 0 )
					continue;

				if ( Field.m_TypeObject == BADADDR || !m_ByObject.count( Field.m_TypeObject ) )
				{
					bool FromStore = false;
					ea_t Value = ResolveSlot( Field.m_Record + static_cast< ea_t >( L.m_FieldType ), &FromStore );
					if ( Value != BADADDR && FromStore )
					{
						Field.m_TypeObject = Value;
						m_Stats.m_FieldTypesFromStores++;
					}
				}

				if ( L.m_FieldSecondaryType >= 0 && Field.m_SecondaryObject == BADADDR &&
					 ( Field.m_FlagType == BasicType::Array || Field.m_FlagType == BasicType::FixedArray ) )
				{
					ea_t Value = ResolveSlot( Field.m_Record + static_cast< ea_t >( L.m_FieldSecondaryType ) );
					if ( Value != BADADDR )
						Field.m_SecondaryObject = Value;
				}
			}

			if ( Type.m_Kind == TypeKind::Class && L.m_ClassSource == ClassDataSource::StaticData &&
				 Type.m_SuperObject == BADADDR && L.m_ClassSuper >= 0 && m_Mode == LoadMode::Scan )
			{
				Type.m_SuperObject = ResolveSlot( Type.m_Data + static_cast< ea_t >( L.m_ClassSuper ) );
			}

			if ( Type.m_Kind == TypeKind::Array && Type.m_ElementObject == BADADDR && L.m_ArrayElement >= 0 )
				Type.m_ElementObject = ResolveSlot( Type.m_Data + static_cast< ea_t >( L.m_ArrayElement ) );
		}
	}

	void TypeDb::Finalize( )
	{
		auto Lookup = [&]( ea_t object ) -> int
		{
			if ( object == BADADDR )
				return -1;
			auto It = m_ByObject.find( object );
			return It == m_ByObject.end( ) ? -1 : It->second;
		};

		m_Stats.m_Records = m_Types.size( );
		m_Stats.m_ObjectsMapped = m_ByObject.size( );

		for ( auto& Type : m_Types )
		{
			switch ( Type.m_Kind )
			{
			case TypeKind::Class: m_Stats.m_Classes++; break;
			case TypeKind::ValueType: m_Stats.m_ValueTypes++; break;
			case TypeKind::Enum: m_Stats.m_Enums++; break;
			case TypeKind::Primitive: m_Stats.m_Primitives++; break;
			case TypeKind::Array: m_Stats.m_Arrays++; break;
			case TypeKind::Action: m_Stats.m_Actions++; break;
			default: m_Stats.m_Other++; break;
			}

			Type.m_Super = Lookup( Type.m_SuperObject );
			// A class can't derive from itself or from a non-class.
			if ( Type.m_Super >= 0 && ( &m_Types[static_cast< size_t >( Type.m_Super )] == &Type ||
										m_Types[static_cast< size_t >( Type.m_Super )].m_Kind != TypeKind::Class ) )
				Type.m_Super = -1;

			if ( Type.m_Kind == TypeKind::Class )
			{
				if ( Type.m_SuperObject != BADADDR )
					m_Stats.m_ClassesWithSuper++;
				if ( Type.m_Super >= 0 )
					m_Stats.m_SupersResolved++;
				if ( Type.m_FieldCount > 0 && Type.m_Fields.empty( ) )
					m_Stats.m_ClassesMissingFields++;
			}

			Type.m_Element = Lookup( Type.m_ElementObject );

			for ( auto& Field : Type.m_Fields )
			{
				if ( Type.m_Kind == TypeKind::Enum )
				{
					m_Stats.m_EnumValues++;
					continue;
				}

				m_Stats.m_Fields++;
				Field.m_Type = Lookup( Field.m_TypeObject );
				Field.m_Secondary = Lookup( Field.m_SecondaryObject );

				if ( Field.m_Type >= 0 )
					m_Stats.m_FieldTypesResolved++;
				else
					m_Stats.m_FieldTypesUnresolved++;
			}
		}

		// Break inheritance cycles defensively (bounded walk).
		for ( auto& Type : m_Types )
		{
			int Current = Type.m_Super;
			for ( size_t Depth = 0; Current >= 0; Depth++ )
			{
				if ( Depth > 256 || &m_Types[static_cast< size_t >( Current )] == &Type )
				{
					msg( "[FBTools] inheritance cycle at %s; dropping super link\n", Type.m_Name.c_str( ) );
					Type.m_Super = -1;
					break;
				}
				Current = m_Types[static_cast< size_t >( Current )].m_Super;
			}
		}

		// Unique identifiers.
		m_ByName.clear( );
		m_UniqueNames.clear( );
		std::unordered_map<std::string, int> Seen;

		for ( size_t i = 0; i < m_Types.size( ); i++ )
		{
			const auto& Type = m_Types[i];
			m_ByName.emplace( Type.m_Name, static_cast< int >( i ) );

			std::string Base = SanitizeIdentifier( Type.m_Name );
			std::string Name = Base;
			int& Count = Seen[Base];
			if ( Count > 0 )
				Name = Base + "_" + std::to_string( Count + 1 );
			Count++;
			m_UniqueNames.push_back( Name );
		}
	}
}
