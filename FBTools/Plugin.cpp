// FBTools - IDA Pro 9.5 plugin for Frostbite reflection (TypeInfo) data.

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include <ida.hpp>
#include <idp.hpp>
#include <kernwin.hpp>
#include <loader.hpp>
#include <nalt.hpp>

#include "Core/Util.h"
#include "Features/Features.h"
#include "Frostbite/Detect.h"

namespace fbt
{
	// run() argument bits (also usable from scripts:
	//   ida_loader.load_and_run_plugin("fbtools", bits)).
	enum RunBits : size_t
	{
		kRunLoad = 1 << 0,
		kRunPrint = 1 << 1,
		kRunRename = 1 << 2,
		kRunLocalTypes = 1 << 3,
		kRunDumpCpp = 1 << 4,
		kRunDumpFbt = 1 << 5,
		kRunMessages = 1 << 6,
		kRunHandlers = 1 << 7,
		kRunVerbose = 1 << 8,
		kRunReload = 1 << 9,
	};

	struct Settings
	{
		DetectOptions m_Detect;
		std::string m_OutDir;      // empty: <idb dir>/fbtools
		std::string m_TypeNamespace; // empty: layout namespace (dice / fb)
		bool m_Overwrite = false;

		// "key=value;key=value" (from -Ofbtools:... or FBTOOLS_OPTIONS)
		void Parse( const std::string& text )
		{
			for ( const auto& Part : Split( text, ';' ) )
			{
				auto Eq = Part.find( '=' );
				if ( Eq == std::string::npos )
					continue;
				std::string Key = Lower( Trim( Part.substr( 0, Eq ) ) );
				std::string Value = Trim( Part.substr( Eq + 1 ) );

				if ( Key == "version" )
					m_Detect.m_Version = Lower( Value ) == "auto" ? FbVersion::Unknown : VersionFromId( Value );
				else if ( Key == "ptr" )
					m_Detect.m_PtrSize = Value == "auto" ? 0 : std::atoi( Value.c_str( ) );
				else if ( Key == "endian" )
					m_Detect.m_BigEndian = Lower( Value ) == "big" ? 1 : Lower( Value ) == "little" ? 0 : -1;
				else if ( Key == "mode" )
					m_Detect.m_Mode = Lower( Value ) == "list" ? LoadMode::List : Lower( Value ) == "scan" ? LoadMode::Scan : LoadMode::Auto;
				else if ( Key == "head" )
				{
					try
					{
						m_Detect.m_ListHead = static_cast< ea_t >( std::stoull( Value, nullptr, 0 ) );
					}
					catch ( const std::exception& )
					{
						m_Detect.m_ListHead = BADADDR;
					}
				}
				else if ( Key == "out" )
					m_OutDir = Value;
				else if ( Key == "ns" )
					m_TypeNamespace = Value;
				else if ( Key == "overwrite" )
					m_Overwrite = Value == "1" || Lower( Value ) == "true";
			}
		}
	};

	class FbToolsPlugin;

	class Action : public action_handler_t
	{
	public:
		Action( FbToolsPlugin* owner, size_t bits, bool needsTypes )
			: m_Owner( owner ), m_Bits( bits ), m_NeedsTypes( needsTypes ) { }

		int idaapi activate( action_activation_ctx_t* ) override;
		action_state_t idaapi update( action_update_ctx_t* ) override;

	private:
		FbToolsPlugin* m_Owner;
		size_t m_Bits;
		bool m_NeedsTypes;
	};

	class SettingsAction : public action_handler_t
	{
	public:
		explicit SettingsAction( FbToolsPlugin* owner ) : m_Owner( owner ) { }
		int idaapi activate( action_activation_ctx_t* ) override;
		action_state_t idaapi update( action_update_ctx_t* ) override { return AST_ENABLE_ALWAYS; }

	private:
		FbToolsPlugin* m_Owner;
	};

	class FbToolsPlugin : public plugmod_t
	{
	public:
		FbToolsPlugin( )
		{
			msg( "[FBTools] FBTools %s loaded (IDA %d, %s)\n", kFbToolsVersion, IDA_SDK_VERSION, is_idaq( ) ? "GUI" : "batch/text" );

			qstring Env;
			if ( qgetenv( "FBTOOLS_OPTIONS", &Env ) )
				m_Settings.Parse( Env.c_str( ) );
			if ( const char* Options = get_plugin_options( "fbtools" ) )
				m_Settings.Parse( Options );

			if ( is_idaq( ) )
				RegisterMenu( );
		}

		~FbToolsPlugin( ) override
		{
			for ( const auto& Name : m_ActionNames )
				unregister_action( Name.c_str( ) );
		}

		bool idaapi run( size_t arg ) override
		{
			// Edit > Plugins with arg 0: load and summarise.
			if ( arg == 0 )
				arg = kRunLoad | kRunPrint;
			return Execute( arg, !is_idaq( ) || batch );
		}

		bool Execute( size_t bits, bool quiet )
		{
			if ( ( bits & kRunReload ) || !m_Db )
			{
				if ( !Load( ) )
					return false;
			}

			if ( bits & ( kRunPrint | kRunVerbose ) )
				PrintTypes( *m_Db, ( bits & kRunVerbose ) != 0 );
			if ( bits & kRunRename )
				RenameTypeInfo( *m_Db, m_Settings.m_Overwrite );
			if ( bits & kRunLocalTypes )
				CreateLocalTypes( *m_Db, TypeNamespace( ), m_Settings.m_Overwrite );
			if ( bits & kRunMessages )
				RenameMessages( *m_Db );
			if ( bits & kRunHandlers )
				FindMessageHandlers( *m_Db );
			if ( bits & kRunDumpCpp )
				Dump( true, quiet );
			if ( bits & kRunDumpFbt )
				Dump( false, quiet );
			return true;
		}

		bool Load( )
		{
			m_Db.reset( );
			show_wait_box( "FBTools: locating Frostbite type information..." );

			DetectResult Result;
			bool Found = Detect( m_Settings.m_Detect, Result );
			for ( const auto& Line : Result.m_Log )
				msg( "[FBTools]   %s\n", Line.c_str( ) );

			if ( Found )
			{
				msg( "[FBTools] Detected %s on %s via %s\n", Result.m_Layout.Describe( ).c_str( ), Result.m_Target.Describe( ).c_str( ), Result.m_How.c_str( ) );
				replace_wait_box( "FBTools: reading %s type information...", Result.m_Layout.m_Id );
				m_Db = LoadTypes( Result );
			}

			hide_wait_box( );

			if ( !m_Db )
			{
				msg( "[FBTools] No Frostbite type information found. Use FBTools > Settings to choose the version or a list head.\n" );
				return false;
			}

			msg( "[FBTools] Loaded: %s\n", m_Db->Stats( ).Summary( ).c_str( ) );
			return true;
		}

		std::string TypeNamespace( ) const
		{
			if ( !m_Settings.m_TypeNamespace.empty( ) )
				return m_Settings.m_TypeNamespace == "-" ? std::string( ) : m_Settings.m_TypeNamespace;
			return m_Db ? m_Db->GetLayout( ).m_Namespace : "fb";
		}

		std::string DefaultDumpPath( bool cpp ) const
		{
			std::filesystem::path Dir;
			if ( !m_Settings.m_OutDir.empty( ) )
				Dir = m_Settings.m_OutDir;
			else
			{
				const char* Idb = get_path( PATH_TYPE_IDB );
				Dir = std::filesystem::path( Idb ? Idb : "." ).parent_path( ) / "fbtools";
			}

			char Input[QMAXPATH] = { 0 };
			get_root_filename( Input, sizeof( Input ) );
			std::string Base = std::string( Input[0] ? Input : "game" ) + "." + m_Db->GetLayout( ).m_Id + "." +
				Lower( m_Db->Target( ).PlatformName( ) );
			for ( auto& c : Base )
			{
				if ( c == ' ' )
					c = '_';
			}
			return ( Dir / ( Base + ( cpp ? ".h" : ".fbt" ) ) ).string( );
		}

		void Dump( bool cpp, bool quiet )
		{
			std::string Path = DefaultDumpPath( cpp );

			if ( !quiet )
			{
				const char* Chosen = ask_file( true, Path.c_str( ), cpp ? "FILTER C++ headers|*.h;*.hpp\nSave C++ dump" : "FILTER FBT dumps|*.fbt\nSave FBT dump" );
				if ( !Chosen )
					return;
				Path = Chosen;
			}

			std::error_code Ec;
			std::filesystem::create_directories( std::filesystem::path( Path ).parent_path( ), Ec );

			std::string Error;
			bool Ok = cpp ? DumpCpp( *m_Db, Path, &Error ) : DumpFbt( *m_Db, Path, &Error );
			if ( Ok )
				msg( "[FBTools] Wrote %s\n", Path.c_str( ) );
			else
				msg( "[FBTools] Dump failed: %s\n", Error.c_str( ) );
		}

		void EditSettings( )
		{
			static const char Form[] =
				"FBTools settings\n\n"
				"<~F~rostbite version:b1:0:::>\n"
				"<~P~ointer size:b2:0:::>\n"
				"<~B~yte order:b3:0:::>\n"
				"<~L~oad mode:b4:0:::>\n"
				"<#Address of the global that holds the first TypeInfo* (memory dumps). BADADDR = none#TypeInfo list ~h~ead:$5:18:18::>\n"
				"<#Local types are created as namespace::Type; '-' for none#Local type ~n~amespace:q6:24:24::>\n"
				"<#Rename/replace even when a name or type already exists#~O~verwrite existing names and types:C7>>\n";

			qstrvec_t Versions, PtrSizes, Endians, Modes;
			Versions.push_back( "auto" );
			for ( auto V : AllVersions( ) )
				Versions.push_back( VersionId( V ) );
			PtrSizes.push_back( "auto" );
			PtrSizes.push_back( "4" );
			PtrSizes.push_back( "8" );
			Endians.push_back( "database" );
			Endians.push_back( "little" );
			Endians.push_back( "big" );
			Modes.push_back( "auto" );
			Modes.push_back( "list (runtime dump)" );
			Modes.push_back( "scan (static image)" );

			auto& D = m_Settings.m_Detect;
			int Version = 0;
			auto All = AllVersions( );
			for ( size_t i = 0; i < All.size( ); i++ )
			{
				if ( All[i] == D.m_Version )
					Version = static_cast< int >( i + 1 );
			}
			int Ptr = D.m_PtrSize == 4 ? 1 : D.m_PtrSize == 8 ? 2 : 0;
			int Endian = D.m_BigEndian < 0 ? 0 : D.m_BigEndian ? 2 : 1;
			int Mode = D.m_Mode == LoadMode::List ? 1 : D.m_Mode == LoadMode::Scan ? 2 : 0;
			ea_t Head = D.m_ListHead;
			qstring Ns = m_Settings.m_TypeNamespace.c_str( );
			ushort Flags = m_Settings.m_Overwrite ? 1 : 0;

			if ( ask_form( Form, &Versions, &Version, &PtrSizes, &Ptr, &Endians, &Endian, &Modes, &Mode, &Head, &Ns, &Flags ) <= 0 )
				return;

			D.m_Version = Version > 0 && static_cast< size_t >( Version ) <= All.size( ) ? All[static_cast< size_t >( Version - 1 )] : FbVersion::Unknown;
			D.m_PtrSize = Ptr == 1 ? 4 : Ptr == 2 ? 8 : 0;
			D.m_BigEndian = Endian == 0 ? -1 : Endian == 2 ? 1 : 0;
			D.m_Mode = Mode == 1 ? LoadMode::List : Mode == 2 ? LoadMode::Scan : LoadMode::Auto;
			D.m_ListHead = Head;
			m_Settings.m_TypeNamespace = Ns.c_str( );
			m_Settings.m_Overwrite = ( Flags & 1 ) != 0;

			msg( "[FBTools] Settings: %s\n", D.Describe( ).c_str( ) );
			Load( );
		}

		bool HasTypes( ) const { return m_Db != nullptr; }

	private:
		void AddAction( const char* name, const char* label, const char* tooltip, action_handler_t* handler )
		{
			m_Handlers.emplace_back( handler );
			action_desc_t Desc = ACTION_DESC_LITERAL_PLUGMOD( name, label, handler, this, nullptr, tooltip, -1 );
			if ( !register_action( Desc ) )
			{
				msg( "[FBTools] failed to register action %s\n", name );
				return;
			}
			m_ActionNames.push_back( name );
			attach_action_to_menu( "FBTools/", name, SETMENU_APP );
		}

		void RegisterMenu( )
		{
			create_menu( "FBTools", "FBTools" );

			AddAction( "fbtools:load", "Find TypeInfo (detect and load)", "Detect the Frostbite version and read all reflected types", new Action( this, kRunLoad | kRunReload | kRunPrint, false ) );
			AddAction( "fbtools:settings", "Settings / version override...", "Override version, pointer size, byte order or list head", new SettingsAction( this ) );
			AddAction( "fbtools:print", "Print types", "Print every reflected type with its fields", new Action( this, kRunVerbose, true ) );
			AddAction( "fbtools:rename", "Rename TypeInfo", "Name TypeInfo/TypeInfoData/field tables/modules/default instances", new Action( this, kRunRename, true ) );
			AddAction( "fbtools:types", "Create local types", "Create IDA enums and structs from the reflection data", new Action( this, kRunLocalTypes, true ) );
			AddAction( "fbtools:cpp", "Dump C++ header...", "Write a C++ header with target offsets", new Action( this, kRunDumpCpp, true ) );
			AddAction( "fbtools:fbt", "Dump FBT...", "Write the FBTools text type dump", new Action( this, kRunDumpFbt, true ) );
			AddAction( "fbtools:messages", "Rename messages", "Name message vtables and constructors (FB2+)", new Action( this, kRunMessages, true ) );
			AddAction( "fbtools:handlers", "Find message handlers", "Name OnMessage handlers by message hash (x86/x64)", new Action( this, kRunHandlers, true ) );
		}

		Settings m_Settings;
		std::unique_ptr<TypeDb> m_Db;
		std::vector<std::unique_ptr<action_handler_t>> m_Handlers;
		std::vector<std::string> m_ActionNames;
	};

	int idaapi Action::activate( action_activation_ctx_t* )
	{
		if ( m_NeedsTypes && !m_Owner->HasTypes( ) && !m_Owner->Load( ) )
			return 0;
		m_Owner->Execute( m_Bits, false );
		return 1;
	}

	action_state_t idaapi Action::update( action_update_ctx_t* )
	{
		return AST_ENABLE_ALWAYS;
	}

	int idaapi SettingsAction::activate( action_activation_ctx_t* )
	{
		m_Owner->EditSettings( );
		return 1;
	}
}

static plugmod_t* idaapi Init( )
{
	return new fbt::FbToolsPlugin( );
}

plugin_t PLUGIN =
{
	IDP_INTERFACE_VERSION,
	PLUGIN_MULTI,
	Init,
	nullptr,
	nullptr,
	"Frostbite reflection tools (TypeInfo, dumps, local types)",
	"FBTools: find Frostbite TypeInfo, rename it, dump C++/FBT and create local types.\n"
	"Run with argument bits: 1 load, 2 print, 4 rename, 8 local types, 16 C++ dump,\n"
	"32 FBT dump, 64 messages, 128 handlers, 256 verbose print, 512 reload.\n"
	"Options: -Ofbtools:version=fb1.5;ptr=4;mode=scan;out=<dir>;ns=<namespace>",
	"FBTools",
	nullptr,
};
