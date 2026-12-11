#include "Shape.h"

#include <algorithm>
#include <functional>
#include <unordered_set>

#include "../Core/Util.h"

namespace fbt
{
	uint32_t ScalarSize( BasicType type, int ptrSize )
	{
		switch ( type )
		{
		case BasicType::Boolean:
		case BasicType::Char:
		case BasicType::Int8:
		case BasicType::Uint8: return 1;
		case BasicType::Int16:
		case BasicType::Uint16: return 2;
		case BasicType::Int32:
		case BasicType::Uint32:
		case BasicType::Float32: return 4;
		case BasicType::Int64:
		case BasicType::Uint64:
		case BasicType::Float64: return 8;
		case BasicType::Int128:
		case BasicType::Uint128:
		case BasicType::Guid: return 16;
		case BasicType::Sha1: return 20;
		case BasicType::CString:
		case BasicType::Pointer: return static_cast< uint32_t >( ptrSize );
		default: return 0;
		}
	}

	std::string CppIdentifier( const std::string& name )
	{
		static const std::unordered_set<std::string> Keywords =
		{
			"alignas", "alignof", "and", "asm", "auto", "bool", "break", "case", "catch", "char", "class", "const",
			"constexpr", "continue", "decltype", "default", "delete", "do", "double", "else", "enum", "explicit",
			"export", "extern", "false", "float", "for", "friend", "goto", "if", "inline", "int", "long", "mutable",
			"namespace", "new", "noexcept", "not", "nullptr", "operator", "or", "private", "protected", "public",
			"register", "return", "short", "signed", "sizeof", "static", "struct", "switch", "template", "this",
			"throw", "true", "try", "typedef", "typeid", "typename", "union", "unsigned", "using", "virtual",
			"void", "volatile", "while", "xor", "NULL", "TRUE", "FALSE", "min", "max",
		};

		std::string Id = SanitizeIdentifier( name );
		if ( Keywords.count( Id ) )
			Id += "_";
		return Id;
	}

	namespace
	{
		uint32_t TypeSizeOr( const TypeDb& db, int index, uint32_t fallback )
		{
			if ( index < 0 )
				return fallback;
			uint32_t Size = db.Types( )[static_cast< size_t >( index )].m_Size;
			return Size ? Size : fallback;
		}

		MemberShape ShapeField( const TypeDb& db, const FbField& field )
		{
			const int Ptr = db.GetLayout( ).m_PtrSize;
			const auto& Types = db.Types( );
			MemberShape M;
			M.m_Field = &field;
			M.m_Offset = field.m_Offset;

			const FbType* Ref = field.m_Type >= 0 ? &Types[static_cast< size_t >( field.m_Type )] : nullptr;
			BasicType Basic = Ref ? Ref->m_Basic : field.m_FlagType;
			if ( field.m_FlagType == BasicType::Array || field.m_FlagType == BasicType::FixedArray )
				Basic = field.m_FlagType;
			if ( Ref && Ref->m_Kind == TypeKind::Enum )
				Basic = BasicType::Enum;
			if ( Ref && Ref->m_Kind == TypeKind::ValueType )
				Basic = BasicType::ValueType;
			if ( Ref && Ref->m_Kind == TypeKind::Class )
				Basic = BasicType::Class;

			M.m_Basic = Basic;
			if ( Ref )
				M.m_Note = Ref->m_Name;

			switch ( Basic )
			{
			case BasicType::Enum:
				M.m_Repr = Repr::Enum;
				M.m_TypeIndex = field.m_Type;
				M.m_Size = TypeSizeOr( db, field.m_Type, 4 );
				break;

			case BasicType::ValueType:
				M.m_Repr = Repr::Value;
				M.m_TypeIndex = field.m_Type;
				M.m_Size = TypeSizeOr( db, field.m_Type, 0 );
				if ( M.m_Size == 0 )
					M.m_Repr = Repr::Opaque;
				break;

			case BasicType::Class:
			case BasicType::DbObject:
				// Class-typed fields are references.
				M.m_Repr = Repr::ClassRef;
				M.m_TypeIndex = ( Ref && Ref->m_Kind == TypeKind::Class ) ? field.m_Type : -1;
				M.m_Size = static_cast< uint32_t >( Ptr );
				break;

			case BasicType::Array:
			{
				M.m_Repr = Repr::Array;
				int Element = field.m_Secondary >= 0 ? field.m_Secondary : ( Ref ? Ref->m_Element : -1 );
				M.m_ElementIndex = Element;
				if ( Element >= 0 )
				{
					M.m_ElementBasic = Types[static_cast< size_t >( Element )].m_Basic;
					M.m_Note = "Array<" + Types[static_cast< size_t >( Element )].m_Name + ">";
				}
				M.m_Size = TypeSizeOr( db, field.m_Type, static_cast< uint32_t >( Ptr ) );
				break;
			}

			case BasicType::FixedArray:
			{
				M.m_Repr = Repr::FixedArray;
				int Element = field.m_Secondary >= 0 ? field.m_Secondary : ( Ref ? Ref->m_Element : -1 );
				M.m_ElementIndex = Element;
				M.m_Count = field.m_ArraySize;
				uint32_t ElementSize = Element >= 0 ? TypeSizeOr( db, Element, 0 ) : 0;
				if ( Element >= 0 )
					M.m_ElementBasic = Types[static_cast< size_t >( Element )].m_Basic;
				M.m_Size = ElementSize * M.m_Count;
				if ( M.m_Size == 0 )
				{
					M.m_Repr = Repr::Opaque;
					M.m_Size = Ref ? Ref->m_Size : 0;
				}
				break;
			}

			case BasicType::String:
			case BasicType::CString:
			{
				uint32_t Size = TypeSizeOr( db, field.m_Type, static_cast< uint32_t >( Ptr ) );
				M.m_Repr = Size == static_cast< uint32_t >( Ptr ) ? Repr::CString : Repr::Opaque;
				M.m_Size = Size;
				break;
			}

			default:
			{
				uint32_t Natural = ScalarSize( Basic, Ptr );
				uint32_t Size = TypeSizeOr( db, field.m_Type, Natural );
				bool IsScalar = Natural != 0 && Size == Natural && Basic != BasicType::Guid && Basic != BasicType::Sha1 &&
					Basic != BasicType::Int128 && Basic != BasicType::Uint128;
				M.m_Repr = IsScalar ? Repr::Scalar : Repr::Opaque;
				M.m_Size = Size;
				break;
			}
			}

			return M;
		}
	}

	TypeShape BuildShape( const TypeDb& db, int typeIndex )
	{
		TypeShape Shape;
		const auto& Type = db.Types( )[static_cast< size_t >( typeIndex )];
		const uint32_t Size = Type.m_Size;

		uint32_t Floor = 0;
		if ( Type.m_Kind == TypeKind::Class && Type.m_Super >= 0 )
		{
			Shape.m_Base = Type.m_Super;
			Shape.m_BaseSize = db.Types( )[static_cast< size_t >( Type.m_Super )].m_Size;
			Floor = Shape.m_BaseSize;
		}

		std::vector<MemberShape> Members;
		for ( const auto& Field : Type.m_Fields )
			Members.push_back( ShapeField( db, Field ) );

		std::stable_sort( Members.begin( ), Members.end( ), []( const MemberShape& a, const MemberShape& b )
		{
			return a.m_Offset < b.m_Offset;
		} );

		// Itanium-ABI compilers (PS3) reuse a base's tail padding, so derived
		// fields may start before sizeof(base). Fall back to a flat layout then.
		if ( Shape.m_Base >= 0 && !Members.empty( ) && Members.front( ).m_Offset < Shape.m_BaseSize )
		{
			Shape.m_BaseFlattened = true;
			Floor = 0;
		}

		std::unordered_set<std::string> Names;
		for ( size_t i = 0; i < Members.size( ); i++ )
		{
			auto& M = Members[i];

			if ( M.m_Offset < Floor || M.m_Offset >= std::max<uint32_t>( Size, 1 ) )
			{
				Shape.m_Dropped++;
				continue;
			}

			uint32_t Limit = Size - M.m_Offset;
			for ( size_t j = i + 1; j < Members.size( ); j++ )
			{
				if ( Members[j].m_Offset > M.m_Offset )
				{
					Limit = std::min( Limit, Members[j].m_Offset - M.m_Offset );
					break;
				}
			}

			if ( M.m_Size == 0 || M.m_Size > Limit )
			{
				if ( M.m_Size > Limit && !M.m_Note.empty( ) )
					M.m_Note += " (truncated)";
				M.m_Repr = Repr::Opaque;
				M.m_Size = M.m_Size == 0 ? Limit : Limit;
			}

			std::string Base = CppIdentifier( M.m_Field ? M.m_Field->m_Name : "field" );
			std::string Name = Base;
			for ( int n = 2; Names.count( Name ); n++ )
				Name = Base + "_" + std::to_string( n );
			Names.insert( Name );
			M.m_Name = Name;

			Shape.m_Members.push_back( M );
			Floor = M.m_Offset + M.m_Size;
		}

		return Shape;
	}

	std::vector<int> ShapeDependencies( const TypeDb& db, const TypeShape& shape )
	{
		(void)db;
		std::vector<int> Deps;
		if ( shape.m_Base >= 0 && !shape.m_BaseFlattened )
			Deps.push_back( shape.m_Base );

		for ( const auto& M : shape.m_Members )
		{
			if ( M.m_Repr == Repr::Value && M.m_TypeIndex >= 0 )
				Deps.push_back( M.m_TypeIndex );
			if ( M.m_Repr == Repr::FixedArray && M.m_ElementIndex >= 0 )
				Deps.push_back( M.m_ElementIndex );
		}
		return Deps;
	}

	std::vector<int> DefinitionOrder( const TypeDb& db )
	{
		const auto& Types = db.Types( );
		std::vector<int> Order;
		std::vector<uint8_t> State( Types.size( ), 0 ); // 0 new, 1 visiting, 2 done

		for ( size_t i = 0; i < Types.size( ); i++ )
		{
			if ( Types[i].m_Kind == TypeKind::Enum )
			{
				Order.push_back( static_cast< int >( i ) );
				State[i] = 2;
			}
		}

		// Iterative DFS (inheritance chains can be deep).
		auto Visit = [&]( int root )
		{
			std::vector<std::pair<int, size_t>> Stack;
			std::vector<std::vector<int>> DepsCache;
			Stack.push_back( { root, 0 } );
			DepsCache.push_back( ShapeDependencies( db, BuildShape( db, root ) ) );
			State[static_cast< size_t >( root )] = 1;

			while ( !Stack.empty( ) )
			{
				auto& Top = Stack.back( );
				auto& Deps = DepsCache.back( );

				if ( Top.second < Deps.size( ) )
				{
					int Dep = Deps[Top.second++];
					if ( Dep < 0 || State[static_cast< size_t >( Dep )] != 0 )
						continue; // done, or a cycle (impossible for by-value embedding)
					const auto& DepType = Types[static_cast< size_t >( Dep )];
					if ( DepType.m_Kind != TypeKind::Class && DepType.m_Kind != TypeKind::ValueType )
						continue;
					State[static_cast< size_t >( Dep )] = 1;
					Stack.push_back( { Dep, 0 } );
					DepsCache.push_back( ShapeDependencies( db, BuildShape( db, Dep ) ) );
					continue;
				}

				State[static_cast< size_t >( Top.first )] = 2;
				Order.push_back( Top.first );
				Stack.pop_back( );
				DepsCache.pop_back( );
			}
		};

		for ( size_t i = 0; i < Types.size( ); i++ )
		{
			if ( State[i] == 0 && Types[i].m_Kind == TypeKind::ValueType )
				Visit( static_cast< int >( i ) );
		}
		for ( size_t i = 0; i < Types.size( ); i++ )
		{
			if ( State[i] == 0 && Types[i].m_Kind == TypeKind::Class )
				Visit( static_cast< int >( i ) );
		}

		return Order;
	}
}
