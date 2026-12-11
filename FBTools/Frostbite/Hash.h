#pragma once

#include <cstddef>
#include <cstdint>

namespace fb
{
	// Frostbite string hash (djb2 variant: h = h * 33 ^ c), used for message ids.
	constexpr std::uint32_t Hash( const char* pString, std::uint32_t h = 5381 ) noexcept
	{
		return ( *pString == 0 ) ? h : Hash( pString + 1, ( ( h << 5 ) + h ) ^ static_cast< std::uint32_t >( static_cast< unsigned char >( *pString ) ) );
	}

	constexpr std::uint32_t operator""_FB_Hash( const char* pString, std::size_t ) noexcept
	{
		return fb::Hash( pString );
	}
}
