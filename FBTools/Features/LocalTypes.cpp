#include "Features.h"

#include <unordered_set>

#include <ida.hpp>
#include <kernwin.hpp>
#include <typeinf.hpp>

#include "Shape.h"
#include "../Core/Util.h"

namespace fbt
{
	namespace
	{
		const char* const kOwnerTag = "FBTools";

		class TypeBuilder
		{
		public:
			TypeBuilder( const TypeDb& db, const std::string& nameSpace, bool overwrite )
				: m_Db( db )
				, m_Til( get_idati( ) )
				, m_Ns( nameSpace )
				, m_Overwrite( overwrite )
			{
				// A 32-bit target pointer inside a 64-bit database needs __ptr32.
				m_Ptr32 = db.GetLayout( ).m_PtrSize == 4 && inf_is_64bit( );
			}

			LocalTypeStats Run( )
			{
				const auto& Types = m_Db.Types( );
				m_Allowed.assign( Types.size( ), false );

				// Which names may we (re)define?
				for ( size_t i = 0; i < Types.size( ); i++ )
				{
					const auto Kind = Types[i].m_Kind;
					if ( Kind != TypeKind::Class && Kind != TypeKind::ValueType && Kind != TypeKind::Enum )
						continue;
					m_Allowed[i] = MayDefine( IdaName( static_cast< int >( i ) ) );
					if ( !m_Allowed[i] )
						m_Stats.m_Skipped++;
				}

				// Pass 1: placeholders so that pointers can refer to any class.
				for ( size_t i = 0; i < Types.size( ); i++ )
				{
					if ( !m_Allowed[i] || Types[i].m_Kind == TypeKind::Enum )
						continue;
					if ( !TypeExists( IdaName( static_cast< int >( i ) ) ) )
						Placeholder( static_cast< int >( i ) );
				}

				// Pass 2: enums. Pass 3: structs in dependency order.
				for ( int Index : DefinitionOrder( m_Db ) )
				{
					if ( !m_Allowed[static_cast< size_t >( Index )] )
						continue;

					if ( Types[static_cast< size_t >( Index )].m_Kind == TypeKind::Enum )
						DefineEnum( Index );
					else
						DefineStruct( Index );

					if ( user_cancelled( ) )
						break;
				}

				return m_Stats;
			}

		private:
			std::string IdaName( int index ) const
			{
				return m_Ns.empty( ) ? m_Db.UniqueName( index ) : m_Ns + "::" + m_Db.UniqueName( index );
			}

			bool TypeExists( const std::string& name ) const
			{
				tinfo_t Tif;
				return Tif.get_named_type( m_Til, name.c_str( ) );
			}

			bool MayDefine( const std::string& name ) const
			{
				tinfo_t Existing;
				if ( !Existing.get_named_type( m_Til, name.c_str( ) ) )
					return true;
				if ( m_Overwrite )
					return true;
				qstring Cmt;
				Existing.get_type_cmt( &Cmt );
				return Cmt.find( kOwnerTag ) != qstring::npos;
			}

			std::string Comment( int index ) const
			{
				const auto& Type = m_Db.Types( )[static_cast< size_t >( index )];
				std::string Cmt = std::string( kOwnerTag ) + ": " + Type.m_Name + " (" + ToString( Type.m_Kind ) + ")";
				if ( !Type.m_Module.empty( ) )
					Cmt += " module " + Type.m_Module;
				Cmt += ", TypeInfoData " + Hex( Type.m_Data );
				return Cmt;
			}

			bool Save( tinfo_t& tif, const std::string& name, int index )
			{
				tinfo_code_t Code = tif.set_named_type( m_Til, name.c_str( ), NTF_REPLACE );
				if ( Code != TERR_OK )
				{
					msg( "[FBTools] cannot create type %s: %s\n", name.c_str( ), tinfo_errstr( Code ) );
					return false;
				}

				tinfo_t Saved;
				if ( Saved.get_named_type( m_Til, name.c_str( ) ) )
					Saved.set_type_cmt( Comment( index ).c_str( ) );
				return true;
			}

			void Placeholder( int index )
			{
				const auto& Type = m_Db.Types( )[static_cast< size_t >( index )];
				udt_type_data_t Udt;
				Udt.total_size = Type.m_Size;
				Udt.unpadded_size = Type.m_Size;
				Udt.set_fixed( true );

				tinfo_t Tif;
				if ( Tif.create_udt( Udt ) )
					Save( Tif, IdaName( index ), index );
			}

			tinfo_t Named( int index, type_t declType ) const
			{
				tinfo_t Tif;
				Tif.get_named_type( m_Til, IdaName( index ).c_str( ), declType, false );
				return Tif;
			}

			tinfo_t Pointer( const tinfo_t& target ) const
			{
				ptr_type_data_t Pi;
				Pi.obj_type = target.empty( ) ? tinfo_t( BTF_VOID ) : target;
				if ( m_Ptr32 )
					Pi.taptr_bits = TAPTR_PTR32;

				tinfo_t Tif;
				Tif.create_ptr( Pi );
				return Tif;
			}

			tinfo_t Bytes( uint32_t size ) const
			{
				tinfo_t Tif;
				Tif.create_array( tinfo_t( BTF_UINT8 ), size );
				return Tif;
			}

			static type_t ScalarType( BasicType type )
			{
				switch ( type )
				{
				case BasicType::Boolean: return BTF_BOOL;
				case BasicType::Char: return BTF_CHAR;
				case BasicType::Int8: return BTF_INT8;
				case BasicType::Uint8: return BTF_UINT8;
				case BasicType::Int16: return BTF_INT16;
				case BasicType::Uint16: return BTF_UINT16;
				case BasicType::Int32: return BTF_INT32;
				case BasicType::Uint32: return BTF_UINT32;
				case BasicType::Int64: return BTF_INT64;
				case BasicType::Uint64: return BTF_UINT64;
				case BasicType::Float32: return BTF_FLOAT;
				case BasicType::Float64: return BTF_DOUBLE;
				default: return BT_UNK;
				}
			}

			tinfo_t ElementType( int element ) const
			{
				if ( element < 0 )
					return tinfo_t( BTF_VOID );

				const auto& E = m_Db.Types( )[static_cast< size_t >( element )];
				if ( E.m_Kind == TypeKind::Class && m_Allowed[static_cast< size_t >( element )] )
					return Pointer( Named( element, BTF_STRUCT ) );
				if ( E.m_Kind == TypeKind::ValueType && m_Allowed[static_cast< size_t >( element )] )
					return Named( element, BTF_STRUCT );
				if ( E.m_Kind == TypeKind::Enum && m_Allowed[static_cast< size_t >( element )] )
					return Named( element, BTF_ENUM );
				type_t Scalar = ScalarType( E.m_Basic );
				if ( Scalar != BT_UNK )
					return tinfo_t( Scalar );
				return tinfo_t( BTF_VOID );
			}

			tinfo_t MemberTinfo( const MemberShape& M ) const
			{
				const int Ptr = m_Db.GetLayout( ).m_PtrSize;
				tinfo_t Tif;

				switch ( M.m_Repr )
				{
				case Repr::Scalar:
				{
					type_t Scalar = ScalarType( M.m_Basic );
					if ( Scalar != BT_UNK )
						Tif = tinfo_t( Scalar );
					else if ( M.m_Basic == BasicType::Pointer )
						Tif = Pointer( tinfo_t( BTF_VOID ) );
					break;
				}
				case Repr::Enum:
					if ( M.m_TypeIndex >= 0 && m_Allowed[static_cast< size_t >( M.m_TypeIndex )] )
						Tif = Named( M.m_TypeIndex, BTF_ENUM );
					break;
				case Repr::Value:
					if ( M.m_TypeIndex >= 0 && m_Allowed[static_cast< size_t >( M.m_TypeIndex )] )
						Tif = Named( M.m_TypeIndex, BTF_STRUCT );
					break;
				case Repr::ClassRef:
					Tif = Pointer( ( M.m_TypeIndex >= 0 && m_Allowed[static_cast< size_t >( M.m_TypeIndex )] ) ?
								   Named( M.m_TypeIndex, BTF_STRUCT ) : tinfo_t( BTF_VOID ) );
					break;
				case Repr::CString:
					Tif = Pointer( tinfo_t( BTF_CHAR ) );
					break;
				case Repr::Array:
					if ( M.m_Size == static_cast< uint32_t >( Ptr ) )
						Tif = Pointer( ElementType( M.m_ElementIndex ) );
					break;
				case Repr::FixedArray:
				{
					tinfo_t Element = ElementType( M.m_ElementIndex );
					if ( !Element.empty( ) && !Element.is_void( ) && M.m_Count )
						Tif.create_array( Element, M.m_Count );
					break;
				}
				default:
					break;
				}

				// Fall back to raw bytes if the type is missing or its size disagrees.
				if ( Tif.empty( ) || Tif.get_size( ) != M.m_Size )
					Tif = Bytes( M.m_Size );
				return Tif;
			}

			void DefineEnum( int index )
			{
				const auto& Type = m_Db.Types( )[static_cast< size_t >( index )];
				const std::string Name = IdaName( index );
				const int Width = ( Type.m_Size == 1 || Type.m_Size == 2 || Type.m_Size == 8 ) ? static_cast< int >( Type.m_Size ) : 4;

				for ( int Attempt = 0; Attempt < 2; Attempt++ )
				{
					enum_type_data_t Ed;
					Ed.taenum_bits |= TAENUM_SIGNED;
					Ed.set_nbytes( Width );

					std::unordered_set<std::string> Seen;
					for ( const auto& Value : Type.m_Fields )
					{
						// IDA enumerator names are global; prefix on conflict.
						std::string Member = Attempt == 0 ? SanitizeIdentifier( Value.m_Name ) :
							m_Db.UniqueName( index ) + "__" + SanitizeIdentifier( Value.m_Name );
						while ( Seen.count( Member ) )
							Member += "_";
						Seen.insert( Member );
						Ed.push_back( edm_t( Member.c_str( ), static_cast< uint64 >( Value.m_EnumValue ) ) );
					}

					tinfo_t Tif;
					if ( !Tif.create_enum( Ed ) )
						break;

					tinfo_code_t Code = Tif.set_named_type( m_Til, Name.c_str( ), NTF_REPLACE );
					if ( Code == TERR_OK )
					{
						tinfo_t Saved;
						if ( Saved.get_named_type( m_Til, Name.c_str( ) ) )
							Saved.set_type_cmt( Comment( index ).c_str( ) );
						m_Stats.m_Enums++;
						return;
					}
				}

				msg( "[FBTools] cannot create enum %s\n", Name.c_str( ) );
				m_Stats.m_Failed++;
			}

			void DefineStruct( int index )
			{
				const auto& Type = m_Db.Types( )[static_cast< size_t >( index )];
				const std::string Name = IdaName( index );
				TypeShape Shape = BuildShape( m_Db, index );
				m_Stats.m_DroppedFields += Shape.m_Dropped;

				udt_type_data_t Udt;
				Udt.total_size = Type.m_Size;
				Udt.unpadded_size = Type.m_Size;
				Udt.set_fixed( true );
				Udt.taudt_bits |= TAUDT_CPPOBJ;

				if ( Shape.m_Base >= 0 && !Shape.m_BaseFlattened && m_Allowed[static_cast< size_t >( Shape.m_Base )] && Shape.m_BaseSize > 0 )
				{
					udm_t Base;
					Base.name = IdaName( Shape.m_Base ).c_str( );
					Base.type = Named( Shape.m_Base, BTF_STRUCT );
					Base.offset = 0;
					Base.size = static_cast< uint64 >( Shape.m_BaseSize ) * 8;
					Base.set_baseclass( );
					if ( !Base.type.empty( ) )
						Udt.push_back( Base );
				}

				for ( const auto& M : Shape.m_Members )
				{
					udm_t Member;
					Member.name = M.m_Name.c_str( );
					Member.type = MemberTinfo( M );
					Member.offset = static_cast< uint64 >( M.m_Offset ) * 8;
					Member.size = static_cast< uint64 >( M.m_Size ) * 8;
					if ( !M.m_Note.empty( ) )
						Member.cmt = M.m_Note.c_str( );
					Udt.push_back( Member );
				}

				tinfo_t Tif;
				if ( !Tif.create_udt( Udt ) || !Save( Tif, Name, index ) )
				{
					m_Stats.m_Failed++;
					return;
				}

				tinfo_t Check;
				if ( Check.get_named_type( m_Til, Name.c_str( ) ) && Check.get_size( ) != Type.m_Size )
					msg( "[FBTools] warning: %s has size 0x%zX in IDA, reflection says 0x%X\n", Name.c_str( ), Check.get_size( ), Type.m_Size );

				m_Stats.m_Structs++;
			}

			const TypeDb& m_Db;
			til_t* m_Til;
			std::string m_Ns;
			bool m_Overwrite;
			bool m_Ptr32 = false;
			std::vector<bool> m_Allowed;
			LocalTypeStats m_Stats;
		};
	}

	LocalTypeStats CreateLocalTypes( const TypeDb& db, const std::string& nameSpace, bool overwrite )
	{
		TypeBuilder Builder( db, nameSpace, overwrite );
		LocalTypeStats Stats = Builder.Run( );
		msg( "[FBTools] Local types: %zu enums, %zu structs, %zu skipped (existing, not created by FBTools), %zu failed, %zu fields dropped\n",
			 Stats.m_Enums, Stats.m_Structs, Stats.m_Skipped, Stats.m_Failed, Stats.m_DroppedFields );
		return Stats;
	}
}
