cmake_minimum_required(VERSION 3.20)
project(Civ6DllLoader LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)

# Common cross-compile flags for Windows x64 DLLs with real SEH support
set(CIV6_COMMON_FLAGS
    -O3
    -msse4.2
    -mpopcnt
    -mbmi
    -mbmi2
    -mlzcnt
    -ffunction-sections
    -fdata-sections
    -DNDEBUG
    -D_WINDOWS
    -D_USRDLL
    -DUNICODE
    -D_UNICODE
    -D_CRT_SECURE_NO_WARNINGS
    -D_SILENCE_ALL_CXX17_DEPRECATION_WARNINGS
    -DNOMINMAX
    -fms-extensions
    -Wno-unknown-pragmas
    -Wno-ignored-attributes
    -Wno-unused-function
    -Wno-switch
)

# Remove global -fasync-exceptions (triggers LLVM 23 SimplifyCFG ICE when mixed with C++ exceptions).
# Call-based __try/__except/__finally still emits full Windows x64 SEH unwind tables without it;
# pure memory-probe leaf TUs (PluginBoundary.cpp) can opt in with -fno-exceptions -Xclang -fasync-exceptions.
set(CIV6_SEH_FLAGS)

# Static link MinGW C/C++/pthread runtimes so DLLs only depend on standard Windows/Wine DLLs
set(CIV6_LINK_FLAGS
    -static
    -static-libgcc
    -static-libstdc++
    -pthread
    -Wl,--enable-stdcall-fixup
    -Wl,--gc-sections
    -Wl,-s
)

# ---------------- Third-party static libraries ----------------

# 1. AsmJit (x86_64 only, static)
file(GLOB ASMJIT_CORE_SRCS "third_party/asmjit_src/asmjit/core/*.cpp")
file(GLOB ASMJIT_SUPPORT_SRCS "third_party/asmjit_src/asmjit/support/*.cpp")
file(GLOB ASMJIT_X86_SRCS "third_party/asmjit_src/asmjit/x86/*.cpp")
add_library(asmjit STATIC ${ASMJIT_CORE_SRCS} ${ASMJIT_SUPPORT_SRCS} ${ASMJIT_X86_SRCS})
target_include_directories(asmjit PUBLIC third_party/asmjit_src)
target_compile_definitions(asmjit PUBLIC ASMJIT_STATIC ASMJIT_NO_AARCH64)
target_compile_options(asmjit PRIVATE -O3 -msse4.2 -mpopcnt -mbmi -mbmi2 -mlzcnt -DNDEBUG -DWIN32_LEAN_AND_MEAN -Wno-everything)

# 2. HDE64 + MinHook (built from C source for MinGW/Clang)
add_library(minhook STATIC
    third_party/hde/hde64.c
    third_party/minhook/buffer.c
    third_party/minhook/trampoline.c
    third_party/minhook/hook.c
)
target_include_directories(minhook PUBLIC DllLoaderRuntime third_party/hde third_party/minhook)
target_compile_options(minhook PRIVATE -O3 -msse4.2 -mpopcnt -mbmi -mbmi2 -mlzcnt -DNDEBUG -DWIN32_LEAN_AND_MEAN -Wno-everything)

# 3. SQLite3 (amalgamation)
add_library(sqlite3_bundled STATIC third_party/sqlite/sqlite3.c)
target_include_directories(sqlite3_bundled PUBLIC third_party/sqlite)
target_compile_options(sqlite3_bundled PRIVATE -O3 -msse4.2 -mpopcnt -mbmi -mbmi2 -mlzcnt -DNDEBUG -DWIN32_LEAN_AND_MEAN -DSQLITE_OMIT_SEH -Wno-everything)

# 4. LZMA decoder
add_library(lzma_dec STATIC third_party/lzma/LzmaDec.c)
target_include_directories(lzma_dec PUBLIC third_party/lzma)
target_compile_options(lzma_dec PRIVATE -O3 -msse4.2 -mpopcnt -mbmi -mbmi2 -mlzcnt -DNDEBUG -Wno-everything)

# ---------------- Sidecar.rc compiled via windres ----------------
set(SIDECAR_RC_SRC "${CMAKE_CURRENT_SOURCE_DIR}/DllLoaderRuntime/Sidecar.rc")
set(SIDECAR_RES_OBJ "${CMAKE_CURRENT_BINARY_DIR}/Sidecar.res.o")
add_custom_command(
    OUTPUT "${SIDECAR_RES_OBJ}"
    COMMAND ${CMAKE_RC_COMPILER}
        -I "${CMAKE_CURRENT_SOURCE_DIR}/DllLoaderRuntime"
        -I "${CMAKE_CURRENT_SOURCE_DIR}/common"
        -O coff
        -i "${SIDECAR_RC_SRC}"
        -o "${SIDECAR_RES_OBJ}"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/DllLoaderRuntime"
    DEPENDS
        "${SIDECAR_RC_SRC}"
        "${CMAKE_CURRENT_SOURCE_DIR}/common/LoaderVersion.h"
        "${CMAKE_CURRENT_SOURCE_DIR}/DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp"
        "${CMAKE_CURRENT_SOURCE_DIR}/DllLoaderRuntime/Resources/Civ6DllLoader_FrontEndUI.lua"
        "${CMAKE_CURRENT_SOURCE_DIR}/DllLoaderRuntime/Resources/Civ6DllLoader_FrontEndUI.xml"
    COMMENT "Compiling Sidecar.rc (symdb + FrontEnd UI + RCDATA 105 version)"
)

# ---------------- Target 1: Civ6DllLoader.runtime.dll ----------------
set(RUNTIME_SRCS
    DllLoaderRuntime/BootGuard.cpp
    DllLoaderRuntime/MatchSplash.cpp
    DllLoaderRuntime/RuntimeEntry.cpp
    DllLoaderRuntime/ProxyExports.cpp
    DllLoaderRuntime/ProxyThunks.S
    DllLoaderRuntime/LoaderUpdate.cpp
    DllLoaderRuntime/LegacyProxyMigration.cpp
    DllLoaderRuntime/LoaderUsage.cpp
    DllLoaderRuntime/ImageAddress.cpp
    DllLoaderRuntime/PristineImage.cpp
    DllLoaderRuntime/LoaderHooks.cpp
    DllLoaderRuntime/CrashCallStack.cpp
    DllLoaderRuntime/PatchRegistry.cpp
    DllLoaderRuntime/SafeProbe.cpp
    DllLoaderRuntime/PluginBoundary.cpp
    DllLoaderRuntime/PluginInFlight.cpp
    DllLoaderRuntime/UiInject.cpp
    DllLoaderRuntime/ConfigIni.cpp
    DllLoaderRuntime/PluginRegistry.cpp
    DllLoaderRuntime/HookLoaderApi.cpp
    DllLoaderRuntime/AddressResolve.cpp
    DllLoaderRuntime/PluginDomain.cpp
    DllLoaderRuntime/ScriptBridge.cpp
    DllLoaderRuntime/EffectRegistry.cpp
    DllLoaderRuntime/RequirementRegistry.cpp
    DllLoaderRuntime/HookEngine.cpp
    DllLoaderRuntime/Civ6MessageBus.cpp
    DllLoaderRuntime/HavokScript.cpp
    DllLoaderRuntime/Localization.cpp
    DllLoaderRuntime/NormHash.cpp
    DllLoaderRuntime/SymbolMatch.cpp
    DllLoaderRuntime/Runtime.cpp
    DllLoaderRuntime/pch.cpp
    common/ModScan.cpp
    common/PluginVersion.cpp
    common/RuntimePackage.cpp
    common/EnabledMods.cpp
    common/Logger.cpp
    common/Profiler.cpp
)

add_library(Civ6DllLoaderRuntime SHARED
    ${RUNTIME_SRCS}
    "${SIDECAR_RES_OBJ}"
    "${CMAKE_CURRENT_SOURCE_DIR}/DllLoaderRuntime/RuntimeExports.def"
)
set_target_properties(Civ6DllLoaderRuntime PROPERTIES
    PREFIX ""
    OUTPUT_NAME "Civ6DllLoader.runtime"
    SUFFIX ".dll"
)
target_include_directories(Civ6DllLoaderRuntime PRIVATE
    DllLoaderRuntime
    common
    third_party/asmjit_src
    third_party/hde
    third_party/lzma
    third_party/sqlite
)
target_compile_definitions(Civ6DllLoaderRuntime PRIVATE
    CIV6_HOOKAPI_BUILD_IMPL
    CIV6_USE_DYNAMIC_PROXY
    ASMJIT_STATIC
    ASMJIT_NO_AARCH64
)
target_compile_options(Civ6DllLoaderRuntime PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:${CIV6_COMMON_FLAGS} ${CIV6_SEH_FLAGS}>
    $<$<COMPILE_LANGUAGE:C>:${CIV6_COMMON_FLAGS}>
)
set_source_files_properties(
    DllLoaderRuntime/SafeProbe.cpp
    PROPERTIES COMPILE_OPTIONS "-fno-exceptions;-Xclang;-fasync-exceptions"
)

target_link_options(Civ6DllLoaderRuntime PRIVATE ${CIV6_LINK_FLAGS})
target_link_libraries(Civ6DllLoaderRuntime PRIVATE
    asmjit
    minhook
    sqlite3_bundled
    lzma_dec
    shell32
    advapi32
    user32
    gdi32
    version
    dbghelp
    psapi
    ole32
    pthread
)

# ---------------- Target 2: GameCore_XP2_Shell_FinalRelease.dll ----------------
set(SHELL_SRCS
    DllLoader/dllmain.cpp
    DllLoader/ShellBootstrap.cpp
    DllLoader/pch.cpp
    common/ModScan.cpp
    common/PluginVersion.cpp
    common/RuntimePackage.cpp
    common/EnabledMods.cpp
    common/Logger.cpp
)

add_library(Civ6DllLoaderShell SHARED
    ${SHELL_SRCS}
    "${CMAKE_CURRENT_SOURCE_DIR}/DllLoader/ShellExports.def"
)
set_target_properties(Civ6DllLoaderShell PROPERTIES
    PREFIX ""
    OUTPUT_NAME "GameCore_XP2_Shell_FinalRelease"
    SUFFIX ".dll"
)
target_include_directories(Civ6DllLoaderShell PRIVATE
    DllLoader
    common
    third_party/sqlite
)
target_compile_options(Civ6DllLoaderShell PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:${CIV6_COMMON_FLAGS}>
)
target_link_options(Civ6DllLoaderShell PRIVATE ${CIV6_LINK_FLAGS})
target_link_libraries(Civ6DllLoaderShell PRIVATE
    sqlite3_bundled
    shell32
    advapi32
    user32
    version
    ole32
    pthread
)

# ---------------- Target 3: Thin pure-C winmm.dll proxy ----------------
set(WINMM_PROXY_RC_SRC "${CMAKE_CURRENT_SOURCE_DIR}/WinmmProxy/WinmmProxy.rc")
set(WINMM_PROXY_RES_OBJ "${CMAKE_CURRENT_BINARY_DIR}/WinmmProxy.res.o")
add_custom_command(
    OUTPUT "${WINMM_PROXY_RES_OBJ}"
    COMMAND ${CMAKE_RC_COMPILER}
        -I "${CMAKE_CURRENT_SOURCE_DIR}/WinmmProxy"
        -I "${CMAKE_CURRENT_SOURCE_DIR}/common"
        -O coff
        -i "${WINMM_PROXY_RC_SRC}"
        -o "${WINMM_PROXY_RES_OBJ}"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/WinmmProxy"
    DEPENDS
        "${WINMM_PROXY_RC_SRC}"
        "${CMAKE_CURRENT_SOURCE_DIR}/common/LoaderVersion.h"
    COMMENT "Compiling WinmmProxy.rc (RCDATA 105 version stamp)"
)

add_library(Civ6WinmmProxy SHARED
    WinmmProxy/WinmmProxy.c
    WinmmProxy/EntryTrampoline.S
    DllLoaderRuntime/ProxyThunks.S
    "${WINMM_PROXY_RES_OBJ}"
    "${CMAKE_CURRENT_SOURCE_DIR}/DllLoaderRuntime/ProxyExports.def"
)
set_target_properties(Civ6WinmmProxy PROPERTIES
    PREFIX ""
    OUTPUT_NAME "winmm"
    SUFFIX ".dll"
)
target_compile_options(Civ6WinmmProxy PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-O2 -fno-builtin -fno-stack-protector -Wall -Wextra>
)
target_link_options(Civ6WinmmProxy PRIVATE
    -nostdlib
    -Wl,-e,DllMain
    -Wl,--enable-stdcall-fixup
    -Wl,--gc-sections
    -Wl,-s
)
target_link_libraries(Civ6WinmmProxy PRIVATE kernel32)
