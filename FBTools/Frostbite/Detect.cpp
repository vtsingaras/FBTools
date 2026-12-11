#include "Detect.h"

#include <algorithm>

#include <ida.hpp>
#include <kernwin.hpp>
#include <name.hpp>

#include "../Core/Analysis.h"
#include "../Core/Util.h"

namespace fbt
{
	namespace
	{
		struct ListSignature
		{
			FbVersion m_Version;
			int m_PtrSize;
			const char* m_Pattern;
			const char* m_Origin;
		};

		// Code patterns that load the global TypeInfo list head. Only useful on
		// memory dumps (the list is built at runtime). x86/x64 only.
		const ListSignature kListSignatures[] =
		{
			{ FbVersion::Fb2, 4, "3B EB 0F 85 ?? ?? ?? ?? 8B 15 [ ?? ?? ?? ?? ]", "bf3 release" },
			{ FbVersion::Fb2013, 8, "48 85 D2 75 ?? 48 89 05 [ ?? ?? ?? ?? ] C3", "bf4" },
			{ FbVersion::Fb2014, 8, "48 85 FF 75 ?? 48 8B 1D [ ?? ?? ?? ?? ] 4C 8B 05 ?? ?? ?? ??", "catalyst closed beta" },
			{ FbVersion::Fb2014, 8, "48 C7 43 ?? ?? ?? ?? ?? 48 8B 05 [ ?? ?? ?? ?? ] 48 89 43 08", "bf1" },
			{ FbVersion::Fb2018, 8, "66 41 39 C1 75 12 48 8B 05 [ ?? ?? ?? ?? ]", "bfv" },
		};

		struct ListSymbol
		{
			FbVersion m_Version;
			const char* m_Name;
		};

		// Symbols for the list head when debug info is present.
		const ListSymbol kListSymbols[] =
		{
			{ FbVersion::Fb1_5, "?c_firstRegisteredType@TypeManager@dice@@2PAVTypeInfo@2@A" },
			{ FbVersion::Fb1_5, "dice::TypeManager::c_firstRegisteredType" },
		};

		const char* ModeName( LoadMode mode )
		{
			switch ( mode )
			{
			case LoadMode::List: return "list";
			case LoadMode::Scan: return "scan";
			default: return "auto";
			}
		}

		bool TryList( const Layout& layout, const TargetInfo& target, ea_t head, size_t minTypes, size_t& count )
		{
			TypeDb Db( layout, target );
			count = 0;
			if ( !Db.LoadFromList( head ) )
				return false;
			count = Db.Types( ).size( );
			return count >= minTypes;
		}
	}

	std::string DetectOptions::Describe( ) const
	{
		std::string S = "version=";
		S += m_Version == FbVersion::Unknown ? "auto" : VersionId( m_Version );
		S += " ptr=" + ( m_PtrSize ? std::to_string( m_PtrSize ) : std::string( "auto" ) );
		S += " endian=" + std::string( m_BigEndian < 0 ? "auto" : m_BigEndian ? "big" : "little" );
		S += " mode=" + std::string( ModeName( m_Mode ) );
		if ( m_ListHead != BADADDR )
			S += " listHead=" + Hex( m_ListHead );
		return S;
	}

	bool Detect( const DetectOptions& options, DetectResult& out )
	{
		TargetInfo Target = QueryDatabaseTarget( );
		if ( options.m_BigEndian >= 0 )
			Target.m_BigEndian = options.m_BigEndian != 0;

		std::vector<int> PtrSizes;
		if ( options.m_PtrSize == 4 || options.m_PtrSize == 8 )
			PtrSizes.push_back( options.m_PtrSize );
		else
		{
			PtrSizes.push_back( Target.m_PtrSize );
			if ( Target.m_DatabaseIs64 )
				PtrSizes.push_back( Target.m_PtrSize == 8 ? 4 : 8 );
		}

		std::vector<FbVersion> Versions;
		if ( options.m_Version != FbVersion::Unknown )
			Versions.push_back( options.m_Version );
		else
			Versions = AllVersions( );

		out = DetectResult( );
		out.m_Log.push_back( "database: " + Target.Describe( ) );
		out.m_Log.push_back( "options: " + options.Describe( ) );

		// 1. Explicit list head.
		if ( options.m_ListHead != BADADDR )
		{
			size_t Best = 0;
			for ( auto Version : Versions )
			{
				for ( int Ptr : PtrSizes )
				{
					Layout L;
					TargetInfo T = Target;
					T.m_PtrSize = Ptr;
					size_t Count = 0;
					if ( !BuildLayout( Version, Ptr, L ) )
						continue;
					TryList( L, T, options.m_ListHead, 1, Count );
					out.m_Log.push_back( std::string( "list " ) + L.m_Id + " ptr" + std::to_string( Ptr ) + ": " + std::to_string( Count ) + " types" );
					if ( Count > Best )
					{
						Best = Count;
						out.m_Layout = L;
						out.m_Target = T;
					}
				}
			}
			out.m_Mode = LoadMode::List;
			out.m_ListHead = options.m_ListHead;
			out.m_How = "manual list head " + Hex( options.m_ListHead );
			return Best > 0;
		}

		// 2. Runtime list via signatures / symbols (memory dumps).
		if ( options.m_Mode != LoadMode::Scan )
		{
			for ( const auto& Sym : kListSymbols )
			{
				if ( std::find( Versions.begin( ), Versions.end( ), Sym.m_Version ) == Versions.end( ) )
					continue;
				ea_t Head = get_name_ea( BADADDR, Sym.m_Name );
				if ( Head == BADADDR )
					continue;

				for ( int Ptr : PtrSizes )
				{
					Layout L;
					TargetInfo T = Target;
					T.m_PtrSize = Ptr;
					size_t Count = 0;
					if ( BuildLayout( Sym.m_Version, Ptr, L ) && TryList( L, T, Head, 16, Count ) )
					{
						out.m_Layout = L;
						out.m_Target = T;
						out.m_Mode = LoadMode::List;
						out.m_ListHead = Head;
						out.m_How = std::string( "symbol " ) + Sym.m_Name;
						return true;
					}
					out.m_Log.push_back( std::string( "symbol " ) + Sym.m_Name + " at " + Hex( Head ) + ": list has " + std::to_string( Count ) + " types (static image?)" );
				}
			}

			if ( Target.IsX86( ) )
			{
				for ( const auto& Sig : kListSignatures )
				{
					if ( std::find( Versions.begin( ), Versions.end( ), Sig.m_Version ) == Versions.end( ) )
						continue;
					if ( std::find( PtrSizes.begin( ), PtrSizes.end( ), Sig.m_PtrSize ) == PtrSizes.end( ) )
						continue;

					ea_t Head = FindPattern( Sig.m_Pattern, Target );
					if ( Head == BADADDR )
						continue;

					Layout L;
					TargetInfo T = Target;
					T.m_PtrSize = Sig.m_PtrSize;
					size_t Count = 0;
					if ( BuildLayout( Sig.m_Version, Sig.m_PtrSize, L ) && TryList( L, T, Head, 16, Count ) )
					{
						out.m_Layout = L;
						out.m_Target = T;
						out.m_Mode = LoadMode::List;
						out.m_ListHead = Head;
						out.m_How = std::string( "signature (" ) + Sig.m_Origin + ")";
						return true;
					}
					out.m_Log.push_back( std::string( "signature " ) + Sig.m_Origin + " matched, list head " + Hex( Head ) + " has " + std::to_string( Count ) + " types" );
				}
			}

			if ( options.m_Mode == LoadMode::List )
				return false;
		}

		// 3. Static scan: score every candidate layout.
		size_t BestScore = 0, BestRecords = 0;
		for ( auto Version : Versions )
		{
			for ( int Ptr : PtrSizes )
			{
				Layout L;
				if ( !BuildLayout( Version, Ptr, L ) )
					continue;

				TargetInfo T = Target;
				T.m_PtrSize = Ptr;
				TypeDb Db( L, T );
				size_t Tables = 0;
				size_t Records = Db.ScoreLayout( 20000, &Tables );
				size_t Score = Records + 4 * Tables;

				out.m_Log.push_back( std::string( "scan " ) + L.m_Id + " ptr" + std::to_string( Ptr ) + ": " +
									 std::to_string( Records ) + " records, " + std::to_string( Tables ) + " field tables" );

				if ( Score > BestScore )
				{
					BestScore = Score;
					BestRecords = Records;
					out.m_Layout = L;
					out.m_Target = T;
				}
			}
		}

		if ( BestRecords < 8 )
			return false;

		out.m_Mode = LoadMode::Scan;
		out.m_How = "static record scan";
		return true;
	}

	std::unique_ptr<TypeDb> LoadTypes( const DetectResult& result )
	{
		auto Db = std::make_unique<TypeDb>( result.m_Layout, result.m_Target );
		bool Ok = result.m_Mode == LoadMode::List ? Db->LoadFromList( result.m_ListHead ) : Db->LoadByScan( );
		if ( !Ok )
			return nullptr;
		return Db;
	}
}
