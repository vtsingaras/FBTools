# FBTools

FBTools is an IDA Pro plugin for Frostbite games. It finds the engine's
reflection data (`TypeInfo`, `ClassInfo`, `FieldInfo`, enums, modules) and turns
it into names, C++ headers, a text type dump and IDA local types.

This fork ports the plugin to **IDA Pro 9.5**, reads every record through a
target-aware reader (pointer size and byte order come from the database, never
from the host), and adds **Frostbite 1.5 / Battlefield: Bad Company 2** support
for both the PC executable and the **PS3** PPU image.

Original plugin by txt (txt231/FBTools), based on IChooseYou's FBTools.

## Platform and version matrix

| Layout id | Engine (game) | Target | Loading | Status in this fork |
| --- | --- | --- | --- | --- |
| `fb1.5` | Frostbite 1.5 (Bad Company 2) | PC x86 | static scan | Verified: BC2 PC Win32 Final + PDB |
| `fb1.5` | Frostbite 1.5 (Bad Company 2) | PS3 PPU (BE, 32-bit pointers) | static scan | Verified: BLES00773 1.05 |
| `fb2` | Frostbite 2 (Battlefield 3) | PC x86 | runtime list (signature) | Upstream-tested on IDA 7.2 only |
| `fb2` | Frostbite 2 (Battlefield 3) | PS3 PPU | static scan | Layout row only, untested (see below) |
| `fb2013` | Frostbite 2013 (Battlefield 4) | PC x64 | runtime list (signature) | Upstream-tested on IDA 7.2 only |
| `fb2014` | Frostbite 2014.4 (BF1, MEC beta) | PC x64 | runtime list (signature) | Upstream-tested on IDA 7.2 only |
| `fb2018` | Frostbite 2018 (Battlefield V) | PC x64 | runtime list (signature) | Upstream-tested on IDA 7.2 only |
| `fb2019` | Frostbite 2019 (FIFA 20) | PC x64 | static scan / manual | From upstream headers, untested |

"Upstream-tested" layouts were ported offset-for-offset from the original
headers; nobody has run them under IDA 9.5 yet.

Results on the two verified targets (headless, IDA 9.5):

| | BC2 PC x86 | BC2 PS3 1.05 |
| --- | ---: | ---: |
| Types | 2018 | 1947 |
| Classes / value types / enums | 1460 / 290 / 249 | 1419 / 284 / 221 |
| Fields (resolved types) | 7111 (7111) | 6734 (6732) |
| Enum values | 2256 | 1682 |
| TypeInfo objects mapped | 2018 | 1867 |
| Load time | ~3 s | ~2 s |

On PC every class/value-type size and every matched field offset agrees with
the PDB (1329/1330 class sizes; the exception is an unrelated PDB type with the
same name, 289/289 value types, 7004 field offsets, 0 mismatches). The
generated PC header and PS3 header compile with all size assertions passing.

## Features

The **FBTools** menu provides the following actions.

- **Find TypeInfo (detect and load)**: detects the version, pointer size and loading mode, then reads all types.
- **Settings / version override**: sets the Frostbite version, pointer size, byte order, load mode, list-head address, local-type namespace and overwrite flag.
- **Print types**: lists every type and its fields in the output window.
- **Rename TypeInfo**: names `TypeInfoData` records, `TypeInfo` objects, field tables, `ModuleInfo`s, default instances (FB2+) and class `createInstance` functions. It follows PPC function descriptors. Names use the database's compiler: MSVC-mangled on MSVC databases, matching the BC2 PDB byte-for-byte, and Itanium-mangled elsewhere, so a PS3 database shows `dice::Vec3::c_TypeInfo`. Existing user or debug-info names are kept unless overwrite is on.
- **Create local types**: creates IDA enums and fixed-layout structs with base classes, embedded value types and enum members. Class references become pointers of the target width, so a 32-bit pointer in a 64-bit PS3 database becomes `T *__ptr32`. FBTools only replaces types it created itself, unless overwrite is on.
- **Dump C++ header**: writes `#pragma pack(1)` structs with explicit padding and a `FB_STATIC_ASSERT_SIZE` per type. Pointers are `FB_PTR(T)`, an integer of the target width unless `FB_TARGET_NATIVE` is defined.
- **Dump FBT**: writes the text type dump described below.
- **Rename messages** (FB2+): names message vtables, slots and constructors.
- **Find message handlers** (FB2+, x86/x64): names `OnMessage` handlers by their hash compares.

## How types are found

Frostbite registers every `TypeInfo` in a global linked list at startup, so FBTools has two loading modes.

**Runtime list**, for memory dumps: FBTools walks `TypeInfo::m_pNext` from the list head. It finds the head through the original code signatures (x86/x64), through debug symbols such as BC2's `TypeManager::c_firstRegisteredType`, or from an address you give it. The walk is bounded and stops on cycles.

**Static scan**, for executables on disk: in an unpatched executable the list is empty and, on FB1.5, the `TypeInfo` objects are zero-filled. FBTools works in four steps.

1. It scans data segments for `TypeInfoData` records. A record must have a valid name string, a valid `ModuleInfo` with a name, and plausible flags.
2. It finds each record's static initialiser and resolves the constructor call's arguments with IDA's register tracker. On PowerPC it also uses its own tracer, which covers TOC loads, PIC GOT loads (`bcl`/`mflr`) and `mr`/`addi` chains. These arguments give the `TypeInfo` object; on FB1.5 they also give the super class, create function and class field table, which exist only as `ClassInfo::ClassInfo(data, super, create, fields)` arguments.
3. It recovers field-type pointers that the image leaves null. Initialisers store these at runtime; FBTools resolves them from the stores.
4. It scores every layout and pointer size. Field-table validation tells the layouts apart, because FB1.5 and 32-bit FB2 share the `TypeInfoData` prefix.

## Building (IDA 9.5 SDK)

You need the IDA 9.x SDK (the directory with `include/`, `lib/` and `cmake/`), CMake 3.25+ and Ninja, plus Visual Studio 2022 or later on Windows.

```powershell
$env:IDASDK = 'C:\path\to\idasdk\src'
cmake --preset release
cmake --build --preset release                     # build\release\plugins\fbtools.dll
cmake --build --preset release --target install_user   # copy into %APPDATA%\Hex-Rays\IDA Pro\plugins
```

IDA 9 ships only the 64-bit kernel, so there is a single `fbtools.dll`. It
handles 32-bit targets through the target reader. The build uses `/W4`. The
SDK turns off its conversion and deprecation warnings for add-ons;
`FBTOOLS_STRICT`, on by default, turns them back on for FBTools sources, and
`-DFBTOOLS_WERROR=ON` turns warnings into errors.

`FBTools.sln` builds the same plugin with MSBuild and reads the SDK from `IDASDK` (or `/p:IdaSdkDir=...`):

```powershell
msbuild FBTools.sln /p:Configuration=Release /p:Platform=x64   # build\msbuild\Release\fbtools.dll
```

Remove devkitPro/MSYS directories from `PATH` before building. Their
toolchains otherwise get picked up instead of MSVC.

## Installing

Copy `fbtools.dll` into `%APPDATA%\Hex-Rays\IDA Pro\plugins` (per user) or IDA's
`plugins` directory. IDA logs `[FBTools] FBTools 4.0.0 loaded` at startup, in
both the GUI and batch mode.

## Headless use

`run(arg)` takes a bit mask, so scripts and `idat -A -S` runs can drive the plugin:

| Bit | Action |
| ---: | --- |
| 1 | load (detect and read types) |
| 2 | print summary |
| 4 | rename |
| 8 | create local types |
| 16 | C++ dump |
| 32 | FBT dump |
| 64 | rename messages |
| 128 | find message handlers |
| 256 | verbose print (all fields) |
| 512 | force reload |

```python
import ida_auto, ida_loader
ida_auto.auto_wait()
ida_loader.load_and_run_plugin("fbtools", 0x3D)   # load, rename, types, C++ and FBT dumps
```

Pass options as `-Ofbtools:key=value;key=value` on the IDA command line or in the
`FBTOOLS_OPTIONS` environment variable:

| Key | Values |
| --- | --- |
| `version` | `auto`, `fb1.5`, `fb2`, `fb2013`, `fb2014`, `fb2018`, `fb2019` (aliases: `bc2`, `bf3`, `bf4`, `bf1`, `bfv`) |
| `ptr` | `auto`, `4`, `8` |
| `endian` | `auto`, `little`, `big` |
| `mode` | `auto`, `list`, `scan` |
| `head` | address of the global holding the first `TypeInfo*` (list mode) |
| `out` | dump directory (default: `<idb dir>\fbtools`) |
| `ns` | namespace for local types (default `dice` / `fb`; `-` for none) |
| `overwrite` | `1` to replace existing names and non-FBTools types |

## FBT format

FBT is a line-oriented, diff-friendly dump:

```
fbt 1
generator FBTools 4.0.0
target platform=PS3 proc=PPC ptr=4 endian=big
layout id=fb1.5 namespace=dice mode=scan
stats types=... fields=...

type valuetype Vec3
  size 0x10
  align 16
  flags 0xD029 category=2 code=2 basic=ValueType
  module Core
  typeinfodata 0x121C218
  typeinfo 0x13C39D8
  fieldinfodata 0x100720C
  fieldcount 3
  field x offset=0x0 type=Float32 flags=0x0000
  ...
end
```

Kinds are `class`, `valuetype`, `enum`, `primitive`, `array`, `action` and
`unknown`. Enums use `value <name> <int>` lines. Fields may carry
`container=Array|FixedArray`, `element=<type>` and `count=<n>`. An unresolved
type prints as `?@<TypeInfo address>`.

## PS3 notes

- The PS3 loader produces a 64-bit PowerPC database, but PPU pointers are 32-bit. FBTools reads pointers as 32-bit big-endian, emits `__ptr32` pointers in local types and `uint32_t` in `FB_PTR`. On PPC big-endian 64-bit databases it scores both pointer sizes during auto-detection.
- The BC2 1.05 layout is the same as the PC PDB layout. `TypeInfoData` is 0x18 bytes: name, flags, u16 size, module, u8 alignment, u8 fieldCount, version, pad, marshaledSize and attributes. Value-type and enum data add a field-table pointer at +0x18. `FieldInfoData` is 0x18 bytes: name, flags, arraySize, fieldType, secondaryType (the array element), u32 offset or enum value, and attributes. Type codes are BC2's own `dice::TypeCode` values, not FB2's.
- Root classes pass themselves as their super class (`ClassInfo(this, data, this, ...)`). FBTools treats that as "no base class".
- The SNC/Itanium ABI can reuse a base class's tail padding. When a derived field starts inside the base class's size, the dumper flattens that class instead of using C++ inheritance.
- Create functions are function descriptors (OPDs). Rename names both the descriptor and its entry point.
- Known gap: about 80 records of the BC2 PS3 *Emitter* module are registered through a table-driven initialiser that has no direct code references. These types are dumped with names, sizes, enum values and value-type fields, but without a `TypeInfo` object, super class or class field table.

## Adding PS3 Battlefield 3 (Frostbite 2)

BF3 on PS3 is the `fb2` layout with 4-byte, big-endian pointers. That row
already exists in `FBTools/Frostbite/Layout.cpp` (`BuildFb2Common`), with
offsets that scale by pointer size. To bring it up:

1. Load the EBOOT with the PS3 loader and run **Find TypeInfo**. The scan log prints the record and field-table counts for every layout and pointer size; `fb2 ptr4` should win.
2. If it doesn't, find one known record by hand (search for a type name string and its referencing data) and compare its bytes with `BuildFb2Common`. The usual suspects are `TypeInfoData` (name, flags, u16 size, module, u8 alignment, u8 fieldCount), `ClassInfoData` (super, create, fields at `4P`/`5P`/`6P`), `ValueTypeInfoData` (default and fields at `4P`/`5P`) and the 3P-byte `FieldInfoData` with a u16 offset at `P+2`.
3. Fix the offsets in a new `FbVersion` row (or adjust the existing one), or add a `TypeCode` table if the codes differ. The readers need no changes.
4. If FB2 `TypeInfo` objects are built by constructor calls like BC2's, static linking works unchanged; the constructor argument slots are `m_CtorArg*`. Otherwise set `head=` in a memory dump and use list mode.
5. Verify with the FBT dump and by compiling the generated header: every struct has a size assertion.

## Credits

- txt (FBTools), ICY (original FBTools)
- jd62 (fb2018), Reunion (BF4 SDK)
- Bad Company 2 support: layouts from the BC2 PC PDB, verified on the PS3 1.05 image

## License

No license file was present upstream; this fork keeps the upstream terms.
