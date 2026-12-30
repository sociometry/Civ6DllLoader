// test_proton_seh.cpp -- Windows x64 runtime test (runnable under Proton/Wine or Windows)
// Verifies:
//   1) SafeProbe SEH catches real Access Violations (NULL, unmapped, PAGE_NOACCESS, PAGE_READONLY write)
//   2) MinHook MH_SetSkipThreadFreeze(TRUE) + MH_QueueEnableHook + MH_ApplyQueued works cleanly
//
// Build (cross-compiled on Linux):
//   clang++ --target=x86_64-w64-mingw32 -O2 -fms-extensions -static -static-libgcc -static-libstdc++ \
//     -ICiv6DllLoader/DllLoaderRuntime Civ6DllLoader/tests/test_proton_seh.cpp \
//     build/Civ6DllLoader/CMakeFiles/Civ6DllLoaderRuntime.dir/DllLoaderRuntime/SafeProbe.cpp.obj \
//     build/Civ6DllLoader/libminhook.a -o build/tests/test_proton_seh.exe

#include <windows.h>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "SafeProbe.h"
#include "MinHook.h"

static int g_detourHits = 0;

typedef int (*TargetFn)(int);
static TargetFn g_origTarget = nullptr;

__declspec(noinline) static int TargetFunc(int x) {
    volatile int y = x + 10;
    return y * 2;
}

static int DetourFunc(int x) {
    ++g_detourHits;
    return g_origTarget(x) + 1;
}

int main() {
    // 1. SafeProbe SEH tests against real faulting memory
    void* outPtr = reinterpret_cast<void*>(0x1234);
    assert(!SafeProbe::TryReadPtr(nullptr, &outPtr));
    assert(!SafeProbe::TryReadPtr(reinterpret_cast<const void*>(0x1000), &outPtr));
    assert(outPtr == nullptr);

    void* noAccess = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    assert(noAccess != nullptr);
    assert(!SafeProbe::TryReadPtr(noAccess, &outPtr));
    assert(!SafeProbe::TryWritePtr(noAccess, reinterpret_cast<void*>(0x5678)));
    int32_t i32 = 99;
    assert(!SafeProbe::TryReadInt32(noAccess, &i32));
    assert(i32 == 0);
    uint8_t buf[16]{};
    assert(!SafeProbe::TryReadRaw(noAccess, buf, 16, 16));
    size_t slen = 99;
    assert(!SafeProbe::TryStrLenRaw(static_cast<const char*>(noAccess), 64, &slen));
    assert(slen == 0);

    // Valid read/write checks
    DWORD oldProt = 0;
    assert(VirtualProtect(noAccess, 4096, PAGE_READWRITE, &oldProt));
    void* sentinel = reinterpret_cast<void*>(0xDEADBEEFULL);
    assert(SafeProbe::TryWritePtr(noAccess, sentinel));
    assert(SafeProbe::TryReadPtr(noAccess, &outPtr) && outPtr == sentinel);

    // Read-only write must fault cleanly and return false
    assert(VirtualProtect(noAccess, 4096, PAGE_READONLY, &oldProt));
    assert(!SafeProbe::TryWritePtr(noAccess, nullptr));
    assert(SafeProbe::TryReadPtr(noAccess, &outPtr) && outPtr == sentinel);
    VirtualFree(noAccess, 0, MEM_RELEASE);
    std::printf("PASS  SafeProbe live SEH fault handling (NULL, PAGE_NOACCESS, PAGE_READONLY)\n");

    // 2. MinHook single-threaded skip-freeze + batched queue enable
    assert(MH_Initialize() == MH_OK);
    MH_SetSkipThreadFreeze(TRUE);
    assert(MH_GetSkipThreadFreeze() == TRUE);
    assert(MH_CreateHook(reinterpret_cast<LPVOID>(&TargetFunc),
                         reinterpret_cast<LPVOID>(&DetourFunc),
                         reinterpret_cast<LPVOID*>(&g_origTarget)) == MH_OK);
    assert(MH_QueueEnableHook(reinterpret_cast<LPVOID>(&TargetFunc)) == MH_OK);
    assert(MH_ApplyQueued() == MH_OK);
    MH_SetSkipThreadFreeze(FALSE);
    assert(MH_GetSkipThreadFreeze() == FALSE);

    int r1 = TargetFunc(5);
    assert(g_detourHits == 1);
    assert(r1 == ((5 + 10) * 2 + 1));

    assert(MH_DisableHook(reinterpret_cast<LPVOID>(&TargetFunc)) == MH_OK);
    assert(MH_RemoveHook(reinterpret_cast<LPVOID>(&TargetFunc)) == MH_OK);
    int r2 = TargetFunc(5);
    assert(g_detourHits == 1);
    assert(r2 == ((5 + 10) * 2));
    assert(MH_Uninitialize() == MH_OK);
    std::printf("PASS  MinHook skip-freeze + queued batch apply + disable/remove\n");
    return 0;
}
