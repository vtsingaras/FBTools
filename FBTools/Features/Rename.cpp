#include "Features.h"

#include <unordered_set>

#include <ida.hpp>
#include <bytes.hpp>
#include <kernwin.hpp>
#include <name.hpp>
#include <typeinf.hpp>

#include "../Core/Analysis.h"
#include "../Core/Util.h"

namespace fbt
{
	const char* const kFbToolsVersion = "4.0.0";

	void PrintTypes( const TypeDb& db, bool verbose )
	{
		const auto& Types = db.Types( );
		msg( "[FBTools] %s | %s\n", db.Target( ).Describe( ).c_str( ), db.GetLayout( ).Describe( ).c_str( ) );

		for ( size_t i = 0; i < Types.size( ); i++ )
		{
			const auto& Type = Types[i];

			if ( !verbose )
			{
				msg( "%-9s %-48s size=0x%-5X data=%a obj=%a\n", ToString( Type.m_Kind ), Type.m_Name.c_str( ), Type.m_Size, Type.m_Data, Type.m_Object );
				continue;
			}

			msg( "%s %s : %s size=0x%X fields=%u data=%a obj=%a module=%s\n", ToString( Type.m_Kind ), Type.m_Name.c_str( ),
				 Type.m_Super >= 0 ? Types[static_cast< size_t >( Type.m_Super )].m_Name.c_str( ) : "-",
				 Type.m_Size, Type.m_FieldCount, Type.m_Data, Type.m_Object, Type.m_Module.c_str( ) );

			for ( const auto& Field : Type.m_Fields )
			{
				if ( Type.m_Kind == TypeKind::Enum )
					msg( "    %s = %lld\n", Field.m_Name.c_str( ), static_cast< long long >( Field.m_EnumValue ) );
				else
					msg( "    +0x%04X %-40s %s\n", Field.m_Offset, Field.m_Name.c_str( ),
						 Field.m_Type >= 0 ? Types[static_cast< size_t >( Field.m_Type )].m_Name.c_str( ) : ToString( Field.m_FlagType ) );
			}
		}

		msg( "[FBTools] %s\n", db.Stats( ).Summary( ).c_str( ) );
	}

	namespace
	{
		struct Namer
		{
			bool m_Overwrite;
			RenameStats m_Stats;

			void Name( ea_t ea, const std::string& name )
			{
				if ( ea == BADADDR || ea == 0 || name.empty( ) )
					return;

				flags64_t Flags = get_flags( ea );
				qstring Current = get_name( ea );
				if ( Current == name.c_str( ) )
				{
					m_Stats.m_Unchanged++;
					return;
				}

				if ( !m_Overwrite && has_user_name( Flags ) )
				{
					m_Stats.m_KeptExisting++;
					return;
				}

				if ( SetNameUnique( ea, name ) )
					m_Stats.m_Renamed++;
				else
				{
					if ( m_Stats.m_Failed < 16 )
						msg( "[FBTools] could not name %a as %s\n", ea, name.c_str( ) );
					m_Stats.m_Failed++;
				}
			}
		};

		// Names follow the database's compiler so that IDA demangles them:
		// MSVC-style (the form of the BC2/BF PC debug symbols) on MSVC
		// databases, Itanium ABI elsewhere (PS3 SNC/GCC). Template names
		// fall back to readable identifiers.
		struct NameScheme
		{
			std::string m_Ns;
			bool m_Fb15;
			bool m_Msvc;

			std::string Owner( const FbType& type ) const
			{
				if ( m_Fb15 && type.m_Kind == TypeKind::Enum )
					return type.m_Name + "_EnumClass";
				if ( m_Fb15 && type.m_Kind == TypeKind::Primitive )
					return type.m_Name + "TypeInfo";
				return type.m_Name;
			}

			bool Mangleable( const FbType& type ) const
			{
				return m_Msvc ? IsPlainIdentifier( type.m_Name ) : !ItaniumName( { m_Ns, type.m_Name } ).empty( );
			}

			std::string Itanium( const FbType& type, const char* member, const char* suffix = "" ) const
			{
				return ItaniumName( { m_Ns, Owner( type ), member }, "_ZN", suffix );
			}

			std::string Data( const FbType& type ) const
			{
				if ( !Mangleable( type ) )
					return "TypeInfoData_" + SanitizeIdentifier( type.m_Name );
				if ( !m_Msvc )
					return Itanium( type, m_Fb15 ? "c_typeinfodata" : "c_TypeInfoData" );

				const std::string Head = ( m_Fb15 ? "?c_typeinfodata@" : "?c_TypeInfoData@" ) + Owner( type ) + "@" + m_Ns + "@@";
				switch ( type.m_Kind )
				{
				case TypeKind::Class:
					return Head + ( m_Fb15 ? "1UTypeInfoData@TypeInfo@2@B" : "1UClassInfoData@ClassInfo@2@B" );
				case TypeKind::ValueType: return Head + "1UValueTypeInfoData@ValueTypeInfo@2@B";
				case TypeKind::Enum: return Head + "1UEnumTypeInfoData@EnumTypeInfo@2@B";
				case TypeKind::Array: return Head + "1UArrayTypeInfoData@ArrayTypeInfo@2@B";
				case TypeKind::Action: return Head + "1UActionTypeInfoData@ActionTypeInfo@2@B";
				case TypeKind::Primitive: return Head + "2UPrimitiveTypeInfoData@PrimitiveTypeInfo@2@A";
				default: return "TypeInfoData_" + SanitizeIdentifier( type.m_Name );
				}
			}

			std::string Object( const FbType& type ) const
			{
				if ( !Mangleable( type ) )
					return "TypeInfo_" + SanitizeIdentifier( type.m_Name );
				if ( !m_Msvc )
					return Itanium( type, "c_TypeInfo" );

				const std::string Head = "?c_TypeInfo@" + Owner( type ) + "@" + m_Ns + "@@";
				switch ( type.m_Kind )
				{
				case TypeKind::Class: return Head + "2VClassInfo@2@A";
				case TypeKind::ValueType: return Head + "2VValueTypeInfo@2@A";
				case TypeKind::Enum: return Head + ( m_Fb15 ? "2VEnumTypeInfo@2@A" : "2VEnumTypeInfo@2@B" );
				case TypeKind::Array: return Head + "2VArrayTypeInfo@2@A";
				case TypeKind::Action: return Head + "2VActionTypeInfo@2@A";
				case TypeKind::Primitive: return Head + "2V12@A";
				default: return "TypeInfo_" + SanitizeIdentifier( type.m_Name );
				}
			}

			std::string Fields( const FbType& type ) const
			{
				if ( !Mangleable( type ) )
					return "FieldInfoData_" + SanitizeIdentifier( type.m_Name );
				if ( !m_Msvc )
					return Itanium( type, "c_fieldinfodata" );
				return "?c_fieldinfodata@" + Owner( type ) + "@" + m_Ns + "@@1QBUFieldInfoData@FieldInfo@2@B";
			}

			std::string Create( const FbType& type ) const
			{
				if ( !Mangleable( type ) )
					return "createInstance_" + SanitizeIdentifier( type.m_Name );
				if ( !m_Msvc )
					return ItaniumName( { m_Ns, type.m_Name, "createInstance" }, "_ZN", "v" );
				return "?createInstance@" + type.m_Name + "@" + m_Ns + "@@SAPAV12@XZ";
			}

			std::string Module( const std::string& module ) const
			{
				if ( !IsPlainIdentifier( module ) )
					return "ModuleInfo_" + SanitizeIdentifier( module );
				if ( !m_Msvc )
					return ItaniumName( { module + "_Module", "c_ModuleInfo" } );
				return "?c_ModuleInfo@" + module + "_Module@@2VModuleInfo@" + m_Ns + "@@A";
			}
		};
	}

	RenameStats RenameTypeInfo( const TypeDb& db, bool overwrite )
	{
		const Reader& R = db.GetReader( );
		NameScheme Scheme{ db.GetLayout( ).m_Namespace, db.GetLayout( ).m_Version == FbVersion::Fb1_5, inf_get_cc_id( ) == COMP_MS };
		Namer N{ overwrite, {} };
		std::unordered_set<ea_t> Modules;

		for ( const auto& Type : db.Types( ) )
		{
			N.Name( Type.m_Data, Scheme.Data( Type ) );
			N.Name( Type.m_Object, Scheme.Object( Type ) );

			if ( Type.m_FieldsEa != BADADDR && Type.m_FieldsEa != 0 && !Type.m_Fields.empty( ) )
				N.Name( Type.m_FieldsEa, Scheme.Fields( Type ) );

			if ( Type.m_ModuleEa != BADADDR && !Type.m_Module.empty( ) && Modules.insert( Type.m_ModuleEa ).second )
				N.Name( Type.m_ModuleEa, Scheme.Module( Type.m_Module ) );

			if ( Type.m_DefaultInstance != BADADDR )
				N.Name( Type.m_DefaultInstance, "_default_" + SanitizeIdentifier( Type.m_Name ) );

			if ( Type.m_CreateFunction != BADADDR )
			{
				ea_t Code = Type.m_CreateFunction;

				// PowerPC64 ELF ABI: function pointers are descriptors {entry, toc}.
				if ( !R.IsCodePointer( Code ) )
				{
					ea_t Entry = 0;
					if ( R.ReadPtr( Code, Entry ) && R.IsCodePointer( Entry ) )
					{
						N.Name( Code, "opd_createInstance_" + SanitizeIdentifier( Type.m_Name ) );
						Code = Entry;
					}
					else
						Code = BADADDR;
				}

				if ( Code != BADADDR )
					N.Name( Code, Scheme.Create( Type ) );
			}
		}

		msg( "[FBTools] Rename: %zu named, %zu already had the same name, %zu existing names kept, %zu failed\n",
			 N.m_Stats.m_Renamed, N.m_Stats.m_Unchanged, N.m_Stats.m_KeptExisting, N.m_Stats.m_Failed );
		return N.m_Stats;
	}
}
