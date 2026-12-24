// WinmmProxy.c -- Pure-C, zero-CRT, zero-TLS, KERNEL32-only winmm.dll proxy for Civ6DllLoader.
//
// Architectural invariants:
//   1. Imports ONLY KERNEL32.dll (no msvcrt, no libstdc++, no libwinpthread, no TLS callbacks,
//      no ole32/shell32/user32/gdi32/dbghelp/version.dll pulled into EXE static import #15).
//   2. Exports all 198 winmm.dll (@2..@182) + aux version.dll (@183..@199) thunks via
//      ProxyThunks.S + ProxyExports.def with valid x64 SEH unwind metadata.
//   3. Synchronous EXE entry-point bootstrap:
//      - In DllMain(DLL_PROCESS_ATTACH), patches the host EXE's AddressOfEntryPoint with a
//        14-byte indirect jump (FF 25 00 00 00 00 <abs64>) to __civ6_entry_trampoline.
//      - When Wine/Windows finishes snapping static imports and releases the Loader Lock, it
//        enters __civ6_entry_trampoline on the main thread (strictly single-threaded, before
//        WinMain, DX11/DXVK, DX12/VKD3D-Proton, or TBB spawn any worker threads).
//      - WinmmProxy_OnExeEntryPoint() immediately restores the original 14 bytes at
//        AddressOfEntryPoint (so .text matches disk bit-for-bit), eagerly resolves
//        <System32>\winmm.dll, loads <exeDir>\Civ6DllLoader.runtime.dll, and invokes
//        Civ6Loader_InitStageA(g_selfModule) synchronously before tail-jumping to the
//        real EXE entry point with all registers preserved.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

typedef struct ProxySpec {
    const char* name;   // NULL -> resolve by ordinal
    uint16_t ordinal;
    uint8_t libIndex;   // 0 = winmm.dll, 1 = version.dll
} ProxySpec;

#define PROXY_COUNT 198u
#define ENTRY_PATCH_BYTES 14u
#define PATH_CAP 512u

static const ProxySpec kProxySpecs[PROXY_COUNT] = {
    { NULL, 2, 0 },
    { "mciExecute", 3, 0 },
    { "CloseDriver", 4, 0 },
    { "DefDriverProc", 5, 0 },
    { "DriverCallback", 6, 0 },
    { "DrvGetModuleHandle", 7, 0 },
    { "GetDriverModuleHandle", 8, 0 },
    { "OpenDriver", 9, 0 },
    { "PlaySound", 10, 0 },
    { "PlaySoundA", 11, 0 },
    { "PlaySoundW", 12, 0 },
    { "SendDriverMessage", 13, 0 },
    { "WOWAppExit", 14, 0 },
    { "auxGetDevCapsA", 15, 0 },
    { "auxGetDevCapsW", 16, 0 },
    { "auxGetNumDevs", 17, 0 },
    { "auxGetVolume", 18, 0 },
    { "auxOutMessage", 19, 0 },
    { "auxSetVolume", 20, 0 },
    { "joyConfigChanged", 21, 0 },
    { "joyGetDevCapsA", 22, 0 },
    { "joyGetDevCapsW", 23, 0 },
    { "joyGetNumDevs", 24, 0 },
    { "joyGetPos", 25, 0 },
    { "joyGetPosEx", 26, 0 },
    { "joyGetThreshold", 27, 0 },
    { "joyReleaseCapture", 28, 0 },
    { "joySetCapture", 29, 0 },
    { "joySetThreshold", 30, 0 },
    { "mciDriverNotify", 31, 0 },
    { "mciDriverYield", 32, 0 },
    { "mciFreeCommandResource", 33, 0 },
    { "mciGetCreatorTask", 34, 0 },
    { "mciGetDeviceIDA", 35, 0 },
    { "mciGetDeviceIDFromElementIDA", 36, 0 },
    { "mciGetDeviceIDFromElementIDW", 37, 0 },
    { "mciGetDeviceIDW", 38, 0 },
    { "mciGetDriverData", 39, 0 },
    { "mciGetErrorStringA", 40, 0 },
    { "mciGetErrorStringW", 41, 0 },
    { "mciGetYieldProc", 42, 0 },
    { "mciLoadCommandResource", 43, 0 },
    { "mciSendCommandA", 44, 0 },
    { "mciSendCommandW", 45, 0 },
    { "mciSendStringA", 46, 0 },
    { "mciSendStringW", 47, 0 },
    { "mciSetDriverData", 48, 0 },
    { "mciSetYieldProc", 49, 0 },
    { "midiConnect", 50, 0 },
    { "midiDisconnect", 51, 0 },
    { "midiInAddBuffer", 52, 0 },
    { "midiInClose", 53, 0 },
    { "midiInGetDevCapsA", 54, 0 },
    { "midiInGetDevCapsW", 55, 0 },
    { "midiInGetErrorTextA", 56, 0 },
    { "midiInGetErrorTextW", 57, 0 },
    { "midiInGetID", 58, 0 },
    { "midiInGetNumDevs", 59, 0 },
    { "midiInMessage", 60, 0 },
    { "midiInOpen", 61, 0 },
    { "midiInPrepareHeader", 62, 0 },
    { "midiInReset", 63, 0 },
    { "midiInStart", 64, 0 },
    { "midiInStop", 65, 0 },
    { "midiInUnprepareHeader", 66, 0 },
    { "midiOutCacheDrumPatches", 67, 0 },
    { "midiOutCachePatches", 68, 0 },
    { "midiOutClose", 69, 0 },
    { "midiOutGetDevCapsA", 70, 0 },
    { "midiOutGetDevCapsW", 71, 0 },
    { "midiOutGetErrorTextA", 72, 0 },
    { "midiOutGetErrorTextW", 73, 0 },
    { "midiOutGetID", 74, 0 },
    { "midiOutGetNumDevs", 75, 0 },
    { "midiOutGetVolume", 76, 0 },
    { "midiOutLongMsg", 77, 0 },
    { "midiOutMessage", 78, 0 },
    { "midiOutOpen", 79, 0 },
    { "midiOutPrepareHeader", 80, 0 },
    { "midiOutReset", 81, 0 },
    { "midiOutSetVolume", 82, 0 },
    { "midiOutShortMsg", 83, 0 },
    { "midiOutUnprepareHeader", 84, 0 },
    { "midiStreamClose", 85, 0 },
    { "midiStreamOpen", 86, 0 },
    { "midiStreamOut", 87, 0 },
    { "midiStreamPause", 88, 0 },
    { "midiStreamPosition", 89, 0 },
    { "midiStreamProperty", 90, 0 },
    { "midiStreamRestart", 91, 0 },
    { "midiStreamStop", 92, 0 },
    { "mixerClose", 93, 0 },
    { "mixerGetControlDetailsA", 94, 0 },
    { "mixerGetControlDetailsW", 95, 0 },
    { "mixerGetDevCapsA", 96, 0 },
    { "mixerGetDevCapsW", 97, 0 },
    { "mixerGetID", 98, 0 },
    { "mixerGetLineControlsA", 99, 0 },
    { "mixerGetLineControlsW", 100, 0 },
    { "mixerGetLineInfoA", 101, 0 },
    { "mixerGetLineInfoW", 102, 0 },
    { "mixerGetNumDevs", 103, 0 },
    { "mixerMessage", 104, 0 },
    { "mixerOpen", 105, 0 },
    { "mixerSetControlDetails", 106, 0 },
    { "mmDrvInstall", 107, 0 },
    { "mmGetCurrentTask", 108, 0 },
    { "mmTaskBlock", 109, 0 },
    { "mmTaskCreate", 110, 0 },
    { "mmTaskSignal", 111, 0 },
    { "mmTaskYield", 112, 0 },
    { "mmioAdvance", 113, 0 },
    { "mmioAscend", 114, 0 },
    { "mmioClose", 115, 0 },
    { "mmioCreateChunk", 116, 0 },
    { "mmioDescend", 117, 0 },
    { "mmioFlush", 118, 0 },
    { "mmioGetInfo", 119, 0 },
    { "mmioInstallIOProcA", 120, 0 },
    { "mmioInstallIOProcW", 121, 0 },
    { "mmioOpenA", 122, 0 },
    { "mmioOpenW", 123, 0 },
    { "mmioRead", 124, 0 },
    { "mmioRenameA", 125, 0 },
    { "mmioRenameW", 126, 0 },
    { "mmioSeek", 127, 0 },
    { "mmioSendMessage", 128, 0 },
    { "mmioSetBuffer", 129, 0 },
    { "mmioSetInfo", 130, 0 },
    { "mmioStringToFOURCCA", 131, 0 },
    { "mmioStringToFOURCCW", 132, 0 },
    { "mmioWrite", 133, 0 },
    { "mmsystemGetVersion", 134, 0 },
    { "sndPlaySoundA", 135, 0 },
    { "sndPlaySoundW", 136, 0 },
    { "timeBeginPeriod", 137, 0 },
    { "timeEndPeriod", 138, 0 },
    { "timeGetDevCaps", 139, 0 },
    { "timeGetSystemTime", 140, 0 },
    { "timeGetTime", 141, 0 },
    { "timeKillEvent", 142, 0 },
    { "timeSetEvent", 143, 0 },
    { "waveInAddBuffer", 144, 0 },
    { "waveInClose", 145, 0 },
    { "waveInGetDevCapsA", 146, 0 },
    { "waveInGetDevCapsW", 147, 0 },
    { "waveInGetErrorTextA", 148, 0 },
    { "waveInGetErrorTextW", 149, 0 },
    { "waveInGetID", 150, 0 },
    { "waveInGetNumDevs", 151, 0 },
    { "waveInGetPosition", 152, 0 },
    { "waveInMessage", 153, 0 },
    { "waveInOpen", 154, 0 },
    { "waveInPrepareHeader", 155, 0 },
    { "waveInReset", 156, 0 },
    { "waveInStart", 157, 0 },
    { "waveInStop", 158, 0 },
    { "waveInUnprepareHeader", 159, 0 },
    { "waveOutBreakLoop", 160, 0 },
    { "waveOutClose", 161, 0 },
    { "waveOutGetDevCapsA", 162, 0 },
    { "waveOutGetDevCapsW", 163, 0 },
    { "waveOutGetErrorTextA", 164, 0 },
    { "waveOutGetErrorTextW", 165, 0 },
    { "waveOutGetID", 166, 0 },
    { "waveOutGetNumDevs", 167, 0 },
    { "waveOutGetPitch", 168, 0 },
    { "waveOutGetPlaybackRate", 169, 0 },
    { "waveOutGetPosition", 170, 0 },
    { "waveOutGetVolume", 171, 0 },
    { "waveOutMessage", 172, 0 },
    { "waveOutOpen", 173, 0 },
    { "waveOutPause", 174, 0 },
    { "waveOutPrepareHeader", 175, 0 },
    { "waveOutReset", 176, 0 },
    { "waveOutRestart", 177, 0 },
    { "waveOutSetPitch", 178, 0 },
    { "waveOutSetPlaybackRate", 179, 0 },
    { "waveOutSetVolume", 180, 0 },
    { "waveOutUnprepareHeader", 181, 0 },
    { "waveOutWrite", 182, 0 },
    { "GetFileVersionInfoA", 183, 1 },
    { "GetFileVersionInfoByHandle", 184, 1 },
    { "GetFileVersionInfoExA", 185, 1 },
    { "GetFileVersionInfoExW", 186, 1 },
    { "GetFileVersionInfoSizeA", 187, 1 },
    { "GetFileVersionInfoSizeExA", 188, 1 },
    { "GetFileVersionInfoSizeExW", 189, 1 },
    { "GetFileVersionInfoSizeW", 190, 1 },
    { "GetFileVersionInfoW", 191, 1 },
    { "VerFindFileA", 192, 1 },
    { "VerFindFileW", 193, 1 },
    { "VerInstallFileA", 194, 1 },
    { "VerInstallFileW", 195, 1 },
    { "VerLanguageNameA", 196, 1 },
    { "VerLanguageNameW", 197, 1 },
    { "VerQueryValueA", 198, 1 },
    { "VerQueryValueW", 199, 1 },
};

extern void __civ6_entry_trampoline(void);

typedef BOOL (WINAPI *Civ6LoaderInitStageAFn)(HMODULE proxyModule, BOOL singleThreaded);

void* g_civ6_proxy_ptrs[PROXY_COUNT];

static INIT_ONCE g_winmmOnce = INIT_ONCE_STATIC_INIT;
static INIT_ONCE g_versionOnce = INIT_ONCE_STATIC_INIT;
static HMODULE g_selfModule = NULL;
static HMODULE g_realWinmm = NULL;
static HMODULE g_realVersion = NULL;

static uint8_t* g_entryPoint = NULL;
static uint8_t g_savedEntryBytes[ENTRY_PATCH_BYTES];
static volatile LONG g_entryPatched = 0;
static volatile LONG g_bootstrapStarted = 0;

/* ---------------- Pure-C helpers (zero CRT imports) ---------------- */

static void CopyBytesVolatile(volatile uint8_t* dst, const uint8_t* src, uint32_t count) {
    for (uint32_t i = 0; i < count; ++i) {
        dst[i] = src[i];
    }
}

static WCHAR AsciiLowerW(WCHAR c) {
    if (c >= L'A' && c <= L'Z') return (WCHAR)(c + (L'a' - L'A'));
    return c;
}

static WCHAR NormPathCharW(WCHAR c) {
    if (c == L'/') return L'\\';
    return AsciiLowerW(c);
}

static uint32_t FindLastSlashW(const WCHAR* s, uint32_t len) {
    for (uint32_t i = len; i > 0; --i) {
        if (s[i - 1] == L'\\' || s[i - 1] == L'/') return i - 1;
    }
    return len;
}

static BOOL PathDirsEqualIgnoreCase(const WCHAR* a, uint32_t aLen, const WCHAR* b, uint32_t bLen) {
    while (aLen > 1 && (a[aLen - 1] == L'\\' || a[aLen - 1] == L'/')) --aLen;
    while (bLen > 1 && (b[bLen - 1] == L'\\' || b[bLen - 1] == L'/')) --bLen;
    if (aLen == 0 || aLen != bLen) return FALSE;
    for (uint32_t i = 0; i < aLen; ++i) {
        if (NormPathCharW(a[i]) != NormPathCharW(b[i])) return FALSE;
    }
    return TRUE;
}

static BOOL IsCiv6ExeName(const WCHAR* name, uint32_t len) {
    static const WCHAR kPrefix[] = L"civilizationvi";
    static const WCHAR kSuffix[] = L".exe";
    const uint32_t kPrefixLen = 14u;
    const uint32_t kSuffixLen = 4u;
    if (len < kPrefixLen + kSuffixLen) return FALSE;
    for (uint32_t i = 0; i < kPrefixLen; ++i) {
        if (AsciiLowerW(name[i]) != kPrefix[i]) return FALSE;
    }
    for (uint32_t i = 0; i < kSuffixLen; ++i) {
        if (AsciiLowerW(name[len - kSuffixLen + i]) != kSuffix[i]) return FALSE;
    }
    return TRUE;
}

static BOOL ShouldActivateInProcess(HMODULE self) {
    WCHAR selfPath[PATH_CAP];
    WCHAR exePath[PATH_CAP];
    const DWORD selfLen = GetModuleFileNameW(self, selfPath, PATH_CAP);
    const DWORD exeLen = GetModuleFileNameW(NULL, exePath, PATH_CAP);
    if (selfLen == 0 || selfLen >= PATH_CAP || exeLen == 0 || exeLen >= PATH_CAP) {
        return FALSE;
    }
    const uint32_t selfSlash = FindLastSlashW(selfPath, selfLen);
    const uint32_t exeSlash = FindLastSlashW(exePath, exeLen);
    if (selfSlash == selfLen || exeSlash == exeLen) return FALSE;
    if (!PathDirsEqualIgnoreCase(selfPath, selfSlash, exePath, exeSlash)) {
        OutputDebugStringA("[Civ6WinmmProxy] sleeping: module dir != host exe dir\n");
        return FALSE;
    }
    const WCHAR* exeName = exePath + exeSlash + 1;
    const uint32_t exeNameLen = exeLen - exeSlash - 1;
    if (!IsCiv6ExeName(exeName, exeNameLen)) {
        OutputDebugStringA("[Civ6WinmmProxy] sleeping: host exe is not CivilizationVI*.exe\n");
        return FALSE;
    }
    return TRUE;
}

/* ---------------- System DLL Forwarding ---------------- */

static void PopulateLib(uint8_t libIndex, HMODULE mod) {
    for (uint32_t i = 0; i < PROXY_COUNT; ++i) {
        if (kProxySpecs[i].libIndex != libIndex) continue;
        FARPROC proc = kProxySpecs[i].name
            ? GetProcAddress(mod, kProxySpecs[i].name)
            : GetProcAddress(mod, MAKEINTRESOURCEA(kProxySpecs[i].ordinal));
        if (proc) {
            InterlockedExchangePointer(&g_civ6_proxy_ptrs[i], (void*)proc);
        }
    }
}

static HMODULE LoadRealSystemDll(const WCHAR* dllName) {
    WCHAR fullPath[MAX_PATH + 64];
    UINT n = GetSystemDirectoryW(fullPath, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        OutputDebugStringA("[Civ6WinmmProxy] GetSystemDirectoryW failed\n");
        return NULL;
    }
    if (fullPath[n - 1] != L'\\') {
        fullPath[n++] = L'\\';
    }
    for (const WCHAR* p = dllName; *p && n + 1 < MAX_PATH + 64; ++p) {
        fullPath[n++] = *p;
    }
    fullPath[n] = L'\0';

    HMODULE self = g_selfModule;
    if (!self) {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)&LoadRealSystemDll, &self);
    }

    HMODULE mod = LoadLibraryW(fullPath);
    if (!mod || mod == self) {
        OutputDebugStringA("[Civ6WinmmProxy] ERROR: failed to load real system DLL (null or self-recursion)\n");
        return NULL;
    }
    return mod;
}

static BOOL CALLBACK InitWinmmOnce(PINIT_ONCE once, PVOID param, PVOID* ctx) {
    (void)once; (void)param; (void)ctx;
    g_realWinmm = LoadRealSystemDll(L"winmm.dll");
    if (g_realWinmm) PopulateLib(0, g_realWinmm);
    return TRUE;
}

static BOOL CALLBACK InitVersionOnce(PINIT_ONCE once, PVOID param, PVOID* ctx) {
    (void)once; (void)param; (void)ctx;
    g_realVersion = LoadRealSystemDll(L"version.dll");
    if (g_realVersion) PopulateLib(1, g_realVersion);
    return TRUE;
}

void* ProxyResolveSlot(uint32_t idx) {
    if (idx >= PROXY_COUNT) return NULL;
    if (kProxySpecs[idx].libIndex == 0) {
        InitOnceExecuteOnce(&g_winmmOnce, InitWinmmOnce, NULL, NULL);
    } else {
        InitOnceExecuteOnce(&g_versionOnce, InitVersionOnce, NULL, NULL);
    }
    return g_civ6_proxy_ptrs[idx];
}

void WinmmProxy_EnsureSystemWinmmLoaded(void) {
    InitOnceExecuteOnce(&g_winmmOnce, InitWinmmOnce, NULL, NULL);
}

/* ---------------- Synchronous EXE Entry-Point Bootstrap ---------------- */

static uint8_t* LocateHostEntryPoint(void) {
    HMODULE exe = GetModuleHandleW(NULL);
    if (!exe) return NULL;
    const uint8_t* base = (const uint8_t*)exe;
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return NULL;
    const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return NULL;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return NULL;
    const DWORD epRva = nt->OptionalHeader.AddressOfEntryPoint;
    const DWORD imgSize = nt->OptionalHeader.SizeOfImage;
    if (epRva == 0 || (uint64_t)epRva + ENTRY_PATCH_BYTES > (uint64_t)imgSize) return NULL;
    return (uint8_t*)(base + epRva);
}

static BOOL InstallEntryPointHook(void) {
    uint8_t* ep = LocateHostEntryPoint();
    if (!ep) {
        OutputDebugStringA("[Civ6WinmmProxy] LocateHostEntryPoint failed\n");
        return FALSE;
    }

    DWORD oldProtect = 0;
    if (!VirtualProtect(ep, ENTRY_PATCH_BYTES, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        OutputDebugStringA("[Civ6WinmmProxy] VirtualProtect(entryPoint) failed\n");
        return FALSE;
    }

    CopyBytesVolatile(g_savedEntryBytes, ep, ENTRY_PATCH_BYTES);
    g_entryPoint = ep;

    uint8_t jmp[ENTRY_PATCH_BYTES];
    jmp[0] = 0xFF;
    jmp[1] = 0x25;
    jmp[2] = 0x00;
    jmp[3] = 0x00;
    jmp[4] = 0x00;
    jmp[5] = 0x00;
    const uint64_t target = (uint64_t)(uintptr_t)&__civ6_entry_trampoline;
    for (uint32_t i = 0; i < 8u; ++i) {
        jmp[6u + i] = (uint8_t)((target >> (i * 8u)) & 0xFFu);
    }

    CopyBytesVolatile(ep, jmp, ENTRY_PATCH_BYTES);
    DWORD ignored = 0;
    VirtualProtect(ep, ENTRY_PATCH_BYTES, oldProtect, &ignored);
    FlushInstructionCache(GetCurrentProcess(), ep, ENTRY_PATCH_BYTES);
    InterlockedExchange(&g_entryPatched, 1);
    return TRUE;
}

static void RestoreEntryPointBytes(void) {
    if (InterlockedCompareExchange(&g_entryPatched, 0, 1) != 1 || !g_entryPoint) {
        return;
    }
    DWORD oldProtect = 0;
    if (VirtualProtect(g_entryPoint, ENTRY_PATCH_BYTES, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        CopyBytesVolatile(g_entryPoint, g_savedEntryBytes, ENTRY_PATCH_BYTES);
        DWORD ignored = 0;
        VirtualProtect(g_entryPoint, ENTRY_PATCH_BYTES, oldProtect, &ignored);
        FlushInstructionCache(GetCurrentProcess(), g_entryPoint, ENTRY_PATCH_BYTES);
    }
}

static void LoadAndRunRuntimeStageA(BOOL synchronousSingleThread) {
    if (InterlockedCompareExchange(&g_bootstrapStarted, 1, 0) != 0) {
        return;
    }

    // Eagerly resolve system32\winmm.dll now (strictly outside Loader Lock).
    WinmmProxy_EnsureSystemWinmmLoaded();

    WCHAR runtimePath[PATH_CAP];
    const DWORD n = GetModuleFileNameW(g_selfModule, runtimePath, PATH_CAP);
    if (n == 0 || n >= PATH_CAP) {
        OutputDebugStringA("[Civ6WinmmProxy] GetModuleFileNameW(self) failed\n");
        return;
    }
    const uint32_t slash = FindLastSlashW(runtimePath, n);
    if (slash == n) return;

    static const WCHAR kRuntimeName[] = L"\\Civ6DllLoader.runtime.dll";
    const uint32_t kRuntimeNameLen = 26u;
    if (slash + kRuntimeNameLen + 1u >= PATH_CAP) return;
    for (uint32_t i = 0; i < kRuntimeNameLen; ++i) {
        runtimePath[slash + i] = kRuntimeName[i];
    }
    runtimePath[slash + kRuntimeNameLen] = L'\0';

    HMODULE hRuntime = LoadLibraryW(runtimePath);
    if (!hRuntime) {
        OutputDebugStringA("[Civ6WinmmProxy] WARN: Civ6DllLoader.runtime.dll not found next to winmm.dll; passthrough only\n");
        return;
    }

    Civ6LoaderInitStageAFn initStageA =
        (Civ6LoaderInitStageAFn)GetProcAddress(hRuntime, "Civ6Loader_InitStageA");
    if (!initStageA) {
        OutputDebugStringA("[Civ6WinmmProxy] ERROR: Civ6DllLoader.runtime.dll missing Civ6Loader_InitStageA export\n");
        return;
    }

    initStageA(g_selfModule, synchronousSingleThread);
}

static DWORD WINAPI FallbackBootstrapThread(LPVOID param) {
    (void)param;
    LoadAndRunRuntimeStageA(FALSE);
    return 0;
}

// Invoked from __civ6_entry_trampoline on the main thread right at AddressOfEntryPoint.
// Must return the restored original AddressOfEntryPoint so the trampoline tail-jumps to it.
void* WinmmProxy_OnExeEntryPoint(void) {
    RestoreEntryPointBytes();
    LoadAndRunRuntimeStageA(TRUE);
    return (void*)g_entryPoint;
}

BOOL WINAPI DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_selfModule = hModule;
        DisableThreadLibraryCalls(hModule);
        if (!ShouldActivateInProcess(hModule)) {
            return TRUE;
        }
        if (!InstallEntryPointHook()) {
            OutputDebugStringA("[Civ6WinmmProxy] WARN: entry-point hook failed; falling back to async thread\n");
            HANDLE hThread = CreateThread(NULL, 0, FallbackBootstrapThread, NULL, 0, NULL);
            if (hThread) CloseHandle(hThread);
        }
    }
    return TRUE;
}
