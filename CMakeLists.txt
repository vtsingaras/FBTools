cmake_minimum_required(VERSION 3.25)

# FBTools - IDA Pro 9.x plugin (single 64-bit build: IDA 9 has no ida32).
#
#   set IDASDK=<path to the IDA SDK "src" directory>
#   cmake --preset release
#   cmake --build --preset release
#
# The SDK's CMake package lives in $IDASDK/cmake.

if(NOT DEFINED idasdk_DIR)
    if(DEFINED IDASDK)
        set(idasdk_DIR "${IDASDK}/cmake")
    elseif(DEFINED ENV{IDASDK})
        set(idasdk_DIR "$ENV{IDASDK}/cmake")
    endif()
endif()

# MSVC discovery for Ninja builds and a Release default (SDK helper).
if(DEFINED idasdk_DIR AND EXISTS "${idasdk_DIR}/idasdk_standalone.cmake")
    include("${idasdk_DIR}/idasdk_standalone.cmake")
endif()

project(FBTools VERSION 4.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# /W4 (MSVC) / -Wall -Wextra for this plugin; the SDK default is /W3.
set(IDA_WARNINGS "all" CACHE STRING "SDK warning level: none, default, all")

# Build into the binary dir instead of the SDK's bin/plugins (must be set
# before find_package: the SDK bakes the directory into ida_add_plugin()).
set(IDA_PLUGIN_DIR "${CMAKE_BINARY_DIR}/plugins")

find_package(idasdk REQUIRED)

set(FBTOOLS_SOURCES
    FBTools/Plugin.cpp
    FBTools/Core/Target.cpp
    FBTools/Core/Analysis.cpp
    FBTools/Core/Ppc.cpp
    FBTools/Frostbite/Layout.cpp
    FBTools/Frostbite/TypeDb.cpp
    FBTools/Frostbite/Detect.cpp
    FBTools/Features/Shape.cpp
    FBTools/Features/Rename.cpp
    FBTools/Features/CppDumper.cpp
    FBTools/Features/FbtDumper.cpp
    FBTools/Features/LocalTypes.cpp
    FBTools/Features/Messages.cpp
)
# Absolute paths: ida_add_plugin() prefixes relative sources with the target
# name when a directory of that name exists (FBTools/ on case-insensitive FS).
list(TRANSFORM FBTOOLS_SOURCES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")

ida_add_plugin(fbtools SOURCES ${FBTOOLS_SOURCES})

# The SDK silences all warnings for add-ons (/w). Keep FBTools' own code at
# /W4 and treat the SDK headers as external instead.
get_target_property(_fbt_opts fbtools COMPILE_OPTIONS)
if(_fbt_opts)
    list(REMOVE_ITEM _fbt_opts "/w" "-w")
    set_target_properties(fbtools PROPERTIES COMPILE_OPTIONS "${_fbt_opts}")
endif()

target_include_directories(fbtools SYSTEM PRIVATE "${IDASDK}/include")

if(MSVC)
    target_compile_options(fbtools PRIVATE /permissive- /utf-8 /external:W0 /external:anglebrackets)
    option(FBTOOLS_WERROR "Treat FBTools warnings as errors" OFF)
    if(FBTOOLS_WERROR)
        target_compile_options(fbtools PRIVATE /WX)
    endif()
    # The SDK interface disables conversion (C4244/C4267), signedness
    # (C4018/C4146) and deprecation (C4996) warnings for every add-on.
    # Re-enable them for FBTools' own sources (source-level options come last).
    option(FBTOOLS_STRICT "Re-enable warnings the SDK turns off" ON)
    if(FBTOOLS_STRICT)
        set_source_files_properties(${FBTOOLS_SOURCES} PROPERTIES
            COMPILE_OPTIONS "/w44244;/w44267;/w44018;/w44146;/w44996")
    endif()
endif()

# cmake --build --preset release --target install_user
# copies the plugin into the per-user IDA plugin directory.
if(WIN32)
    set(FBTOOLS_USER_PLUGIN_DIR "$ENV{APPDATA}/Hex-Rays/IDA Pro/plugins" CACHE PATH "Per-user IDA plugin directory")
else()
    set(FBTOOLS_USER_PLUGIN_DIR "$ENV{HOME}/.idapro/plugins" CACHE PATH "Per-user IDA plugin directory")
endif()

add_custom_target(install_user
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${FBTOOLS_USER_PLUGIN_DIR}"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different "$<TARGET_FILE:fbtools>" "${FBTOOLS_USER_PLUGIN_DIR}"
    DEPENDS fbtools
    COMMENT "Installing fbtools into ${FBTOOLS_USER_PLUGIN_DIR}")
