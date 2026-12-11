#include "Features.h"

#include <fstream>
#include <sstream>

#include <ida.hpp>
#include <nalt.hpp>

#include "Shape.h"
#include "../Core/Util.h"

namespace fbt
{
	// FBT: a line-oriented, diff-friendly description of every reflected type.
	//
	//   fbt 1
	//   target platform=PS3 proc=PPC ptr=4 endian=big
	//   layout id=fb1.5 mode=scan
	//   type <kind> <name>
	//     size 0x10
	//     ...key value lines...
	//     field <name> offset=0x0 type=<type|?> basic=<BasicType> [element=<type>] [count=n] [flags=0x0]
	//     value <name> <int>
	//   end
	bool DumpFbt( const TypeDb& db, const std::string& path, std::string* error )
	{
		const auto& Types = db.Types( );
		const auto& L = db.GetLayout( );
		const auto& T = db.Target( );

		auto TypeRef = [&]( int index ) -> std::string
		{
			return index >= 0 ? Types[static_cast< size_t >( index )].m_Name : std::string( "?" );
		};

		std::ostringstream Out;
		Out << "fbt 1\n";
		Out << "generator FBTools " << kFbToolsVersion << "\n";
		Out << "target platform=" << T.PlatformName( ) << " proc=" << T.m_ProcName << " ptr=" << L.m_PtrSize
			<< " endian=" << ( T.m_BigEndian ? "big" : "little" ) << "\n";
		Out << "layout id=" << L.m_Id << " namespace=" << L.m_Namespace << " mode=" << ( db.Mode( ) == LoadMode::List ? "list" : "scan" ) << "\n";
		Out << "stats " << db.Stats( ).Summary( ) << "\n\n";

		for ( size_t i = 0; i < Types.size( ); i++ )
		{
			const auto& Type = Types[i];
			Out << "type " << ToString( Type.m_Kind ) << " " << Type.m_Name << "\n";
			Out << "  size " << Hex( Type.m_Size ) << "\n";
			Out << "  align " << Type.m_Alignment << "\n";
			Out << "  flags " << Hex( Type.m_Flags, 4 ) << " category=" << Type.m_Category << " code=" << Type.m_Code << " basic=" << ToString( Type.m_Basic ) << "\n";
			if ( !Type.m_Module.empty( ) )
				Out << "  module " << Type.m_Module << "\n";
			if ( Type.m_Super >= 0 )
				Out << "  super " << TypeRef( Type.m_Super ) << "\n";
			else if ( Type.m_SuperObject != BADADDR )
				Out << "  super ? " << Hex( Type.m_SuperObject ) << "\n";
			if ( Type.m_Element >= 0 )
				Out << "  element " << TypeRef( Type.m_Element ) << "\n";
			Out << "  typeinfodata " << Hex( Type.m_Data ) << "\n";
			if ( Type.m_Object != BADADDR )
				Out << "  typeinfo " << Hex( Type.m_Object ) << "\n";
			if ( Type.m_FieldsEa != BADADDR && Type.m_FieldsEa != 0 )
				Out << "  fieldinfodata " << Hex( Type.m_FieldsEa ) << "\n";
			if ( Type.m_DefaultInstance != BADADDR )
				Out << "  default " << Hex( Type.m_DefaultInstance ) << "\n";
			if ( Type.m_CreateFunction != BADADDR )
				Out << "  create " << Hex( Type.m_CreateFunction ) << "\n";
			Out << "  fieldcount " << Type.m_FieldCount << "\n";

			for ( const auto& Field : Type.m_Fields )
			{
				if ( Type.m_Kind == TypeKind::Enum )
				{
					Out << "  value " << Field.m_Name << " " << Field.m_EnumValue << "\n";
					continue;
				}

				Out << "  field " << Field.m_Name << " offset=" << Hex( Field.m_Offset ) << " type=" << TypeRef( Field.m_Type );
				if ( Field.m_Type < 0 && Field.m_TypeObject != BADADDR )
					Out << "@" << Hex( Field.m_TypeObject );
				Out << " flags=" << Hex( Field.m_Flags, 4 );
				if ( Field.m_FlagType == BasicType::Array || Field.m_FlagType == BasicType::FixedArray )
					Out << " container=" << ToString( Field.m_FlagType );
				if ( Field.m_Secondary >= 0 )
					Out << " element=" << TypeRef( Field.m_Secondary );
				if ( Field.m_ArraySize )
					Out << " count=" << Field.m_ArraySize;
				Out << "\n";
			}
			Out << "end\n\n";
		}

		std::ofstream File( path, std::ios::binary | std::ios::trunc );
		if ( !File )
		{
			if ( error )
				*error = "cannot open " + path;
			return false;
		}
		File << Out.str( );
		return static_cast< bool >( File );
	}
}
