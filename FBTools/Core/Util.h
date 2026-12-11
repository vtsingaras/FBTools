#pragma once

// Small string helpers shared by the dumpers and the renaming code.

#include <cstdint>
#include <string>
#include <vector>

#include <pro.h>

namespace fbt
{
	inline std::string Hex( uint64_t value, int minDigits = 0 )
	{
		char Buffer[32];
		qsnprintf( Buffer, sizeof( Buffer ), "0x%0*llX", minDigits, static_cast< unsigned long long >( value ) );
		return Buffer;
	}

	inline bool IsIdentStart( char c )
	{
		return ( c >= 'a' && c <= 'z' ) || ( c >= 'A' && c <= 'Z' ) || c == '_';
	}

	inline bool IsIdentChar( char c )
	{
		return IsIdentStart( c ) || ( c >= '0' && c <= '9' );
	}

	// True for plain C identifiers ("Vec3", "SoldierWeaponData").
	inline bool IsPlainIdentifier( const std::string& s )
	{
		if ( s.empty( ) || !IsIdentStart( s[0] ) )
			return false;

		for ( char c : s )
		{
			if ( !IsIdentChar( c ) )
				return false;
		}
		return true;
	}

	// Turns a reflected name such as "ScriptOrderHandler::InstantOrder<T>"
	// into a usable C/IDA identifier ("ScriptOrderHandler__InstantOrder_T_").
	inline std::string SanitizeIdentifier( const std::string& s )
	{
		std::string Out;
		Out.reserve( s.size( ) + 1 );

		for ( size_t i = 0; i < s.size( ); i++ )
		{
			char c = s[i];

			if ( IsIdentChar( c ) )
				Out += c;
			else if ( c == ':' && i + 1 < s.size( ) && s[i + 1] == ':' )
			{
				Out += "__";
				i++;
			}
			else
				Out += '_';
		}

		if ( Out.empty( ) || !IsIdentStart( Out[0] ) )
			Out.insert( Out.begin( ), '_' );

		return Out;
	}

	inline std::string Lower( std::string s )
	{
		for ( auto& c : s )
		{
			if ( c >= 'A' && c <= 'Z' )
				c = static_cast< char >( c - 'A' + 'a' );
		}
		return s;
	}

	inline std::vector<std::string> Split( const std::string& s, char separator )
	{
		std::vector<std::string> Parts;
		std::string Current;

		for ( char c : s )
		{
			if ( c == separator )
			{
				Parts.push_back( Current );
				Current.clear( );
			}
			else
				Current += c;
		}
		Parts.push_back( Current );
		return Parts;
	}

	inline std::string Trim( const std::string& s )
	{
		size_t b = s.find_first_not_of( " \t\r\n" );
		if ( b == std::string::npos )
			return {};
		size_t e = s.find_last_not_of( " \t\r\n" );
		return s.substr( b, e - b + 1 );
	}

	// Itanium C++ ABI nested name ("_ZN4dice4Vec310c_TypeInfoE") for a list
	// of scopes; components may themselves contain "::". Returns an empty
	// string if any component is not a plain identifier (e.g. templates).
	// 'suffix' is appended after the closing E (e.g. "v" for "(void)").
	inline std::string ItaniumName( const std::vector<std::string>& scopes, const char* prefix = "_ZN", const char* suffix = "" )
	{
		std::string Out = prefix;
		for ( const auto& Scope : scopes )
		{
			size_t Start = 0;
			while ( Start <= Scope.size( ) )
			{
				size_t End = Scope.find( "::", Start );
				std::string Part = Scope.substr( Start, End == std::string::npos ? std::string::npos : End - Start );
				if ( !IsPlainIdentifier( Part ) )
					return {};
				Out += std::to_string( Part.size( ) ) + Part;
				if ( End == std::string::npos )
					break;
				Start = End + 2;
			}
		}
		return Out + "E" + suffix;
	}
}
