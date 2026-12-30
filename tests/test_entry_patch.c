// test_entry_patch.c -- Native Linux x86-64 live execution test for:
//   1) 14-byte FF 25 00 00 00 00 <imm64> entry-point patch + restore + register preservation
//   2) WinmmProxy dormancy checks (CivilizationVI.exe, CivilizationVI_DX12.exe, slash/case folding)
//
// Compile & run on Linux x86-64 host:
//   clang -O2 -Wall -Wextra Civ6DllLoader/tests/test_entry_patch.c -o build/tests/test_entry_patch && build/tests/test_entry_patch

#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define ENTRY_PATCH_BYTES 14u

static uint8_t* g_target_ep = NULL;
static uint8_t g_saved[ENTRY_PATCH_BYTES];
static int g_bootstrap_calls = 0;

static void copy_bytes_volatile(volatile uint8_t* dst, const uint8_t* src, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) dst[i] = src[i];
}

// Called from asm trampoline; restores original 14 bytes and returns restored entry point.
__attribute__((used))
void* test_on_entry_point(void) {
    ++g_bootstrap_calls;
    copy_bytes_volatile(g_target_ep, g_saved, ENTRY_PATCH_BYTES);
    __builtin___clear_cache((char*)g_target_ep, (char*)g_target_ep + ENTRY_PATCH_BYTES);
    return g_target_ep;
}

// Mirrors EntryTrampoline.S exact register preservation + xchg/ret tail jump.
extern void test_entry_trampoline(void);
__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl test_entry_trampoline\n"
    "test_entry_trampoline:\n"
    "    pushq %rax\n"
    "    pushq %rcx\n"
    "    pushq %rdx\n"
    "    pushq %rsi\n"
    "    pushq %rdi\n"
    "    pushq %r8\n"
    "    pushq %r9\n"
    "    pushq %r10\n"
    "    pushq %r11\n"
    "    subq $0x60, %rsp\n"
    "    movaps %xmm0, 0x20(%rsp)\n"
    "    movaps %xmm1, 0x30(%rsp)\n"
    "    movaps %xmm2, 0x40(%rsp)\n"
    "    movaps %xmm3, 0x50(%rsp)\n"
    "    call test_on_entry_point\n"
    "    movaps 0x50(%rsp), %xmm3\n"
    "    movaps 0x40(%rsp), %xmm2\n"
    "    movaps 0x30(%rsp), %xmm1\n"
    "    movaps 0x20(%rsp), %xmm0\n"
    "    addq $0x60, %rsp\n"
    "    popq %r11\n"
    "    popq %r10\n"
    "    popq %r9\n"
    "    popq %r8\n"
    "    popq %rdi\n"
    "    popq %rsi\n"
    "    popq %rdx\n"
    "    popq %rcx\n"
    "    xchgq %rax, (%rsp)\n"
    "    ret\n"
);

// Dormancy logic mirror (exact same algorithm as WinmmProxy.c)
static uint16_t ascii_lower(uint16_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint16_t)(c + ('a' - 'A')) : c;
}
static uint16_t norm_char(uint16_t c) {
    return (c == '/') ? '\\' : ascii_lower(c);
}
static uint32_t find_last_slash(const uint16_t* s, uint32_t len) {
    for (uint32_t i = len; i > 0; --i) {
        if (s[i - 1] == '\\' || s[i - 1] == '/') return i - 1;
    }
    return len;
}
static int dirs_equal(const uint16_t* a, uint32_t aLen, const uint16_t* b, uint32_t bLen) {
    while (aLen > 1 && (a[aLen - 1] == '\\' || a[aLen - 1] == '/')) --aLen;
    while (bLen > 1 && (b[bLen - 1] == '\\' || b[bLen - 1] == '/')) --bLen;
    if (aLen == 0 || aLen != bLen) return 0;
    for (uint32_t i = 0; i < aLen; ++i) {
        if (norm_char(a[i]) != norm_char(b[i])) return 0;
    }
    return 1;
}
static int is_civ6_exe(const uint16_t* name, uint32_t len) {
    static const char prefix[] = "civilizationvi";
    static const char suffix[] = ".exe";
    if (len < 18u) return 0;
    for (uint32_t i = 0; i < 14u; ++i) {
        if (ascii_lower(name[i]) != (uint16_t)prefix[i]) return 0;
    }
    for (uint32_t i = 0; i < 4u; ++i) {
        if (ascii_lower(name[len - 4u + i]) != (uint16_t)suffix[i]) return 0;
    }
    return 1;
}
static uint32_t to_u16(const char* s, uint16_t* out) {
    uint32_t n = 0;
    while (s[n]) { out[n] = (uint8_t)s[n]; ++n; }
    out[n] = 0;
    return n;
}
static int should_activate(const char* mod_path, const char* exe_path) {
    uint16_t mp[256], ep[256];
    uint32_t ml = to_u16(mod_path, mp);
    uint32_t el = to_u16(exe_path, ep);
    uint32_t ms = find_last_slash(mp, ml);
    uint32_t es = find_last_slash(ep, el);
    if (ms == ml || es == el) return 0;
    if (!dirs_equal(mp, ms, ep, es)) return 0;
    return is_civ6_exe(ep + es + 1, el - es - 1);
}

int main(void) {
    // 1. Allocate RWX page and emit a real x86-64 function computing:
    //    uint64_t fn(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    //        return (a ^ 0x11) + b * 3 + c + d;
    //    }
    //    (At least 24 bytes long so 14-byte patch cleanly overwrites its prologue.)
    uint8_t* page = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(page != MAP_FAILED);

    // System V AMD64 args: rdi=a, rsi=b, rdx=c, rcx=d
    static const uint8_t orig_code[] = {
        0x48, 0x89, 0xF8,                   // mov rax, rdi
        0x48, 0x83, 0xF0, 0x11,             // xor rax, 0x11
        0x48, 0x8D, 0x14, 0x76,             // lea rdx_tmp -> lea rdx, [rsi + rsi*2] -- wait: preserve rdx!
        // Use r8 instead:
    };
    (void)orig_code;
    static const uint8_t fn_code[] = {
        0x48, 0x89, 0xF8,                   // mov rax, rdi            (3)
        0x48, 0x83, 0xF0, 0x11,             // xor rax, 0x11           (4) -> 7
        0x4C, 0x8D, 0x04, 0x76,             // lea r8, [rsi + rsi*2]   (4) -> 11
        0x4C, 0x01, 0xC0,                   // add rax, r8             (3) -> 14
        0x48, 0x01, 0xD0,                   // add rax, rdx            (3) -> 17
        0x48, 0x01, 0xC8,                   // add rax, rcx            (3) -> 20
        0xC3                                // ret                     (1) -> 21
    };
    memcpy(page, fn_code, sizeof(fn_code));
    g_target_ep = page;

    // Save original 14 bytes and install exact WinmmProxy 14-byte FF 25 00 00 00 00 <imm64> jump
    copy_bytes_volatile(g_saved, page, ENTRY_PATCH_BYTES);
    uint8_t jmp[ENTRY_PATCH_BYTES];
    jmp[0] = 0xFF; jmp[1] = 0x25;
    jmp[2] = 0x00; jmp[3] = 0x00; jmp[4] = 0x00; jmp[5] = 0x00;
    uint64_t target = (uint64_t)(uintptr_t)&test_entry_trampoline;
    for (uint32_t i = 0; i < 8u; ++i) jmp[6u + i] = (uint8_t)((target >> (i * 8u)) & 0xFFu);
    copy_bytes_volatile(page, jmp, ENTRY_PATCH_BYTES);
    __builtin___clear_cache((char*)page, (char*)page + ENTRY_PATCH_BYTES);

    // First call: must fire trampoline ONCE, restore original 14 bytes, preserve all 4 args, and compute exact result!
    typedef uint64_t (*TestFn)(uint64_t, uint64_t, uint64_t, uint64_t);
    TestFn fn = (TestFn)(void*)page;
    uint64_t res1 = fn(0x100, 7, 1000, 42);
    uint64_t want1 = (0x100 ^ 0x11) + 7 * 3 + 1000 + 42;
    assert(g_bootstrap_calls == 1);
    assert(res1 == want1);
    assert(memcmp(page, fn_code, sizeof(fn_code)) == 0);

    // Second call: entry bytes are restored, trampoline must NOT fire again!
    uint64_t res2 = fn(0x200, 11, 2000, 99);
    uint64_t want2 = (0x200 ^ 0x11) + 11 * 3 + 2000 + 99;
    assert(g_bootstrap_calls == 1);
    assert(res2 == want2);
    munmap(page, 4096);
    printf("PASS  Live x86-64 14-byte entry-point patch/trampoline/restore test (calls=%d, res=0x%lx)\n",
           g_bootstrap_calls, (unsigned long)res1);

    // 2. Dormancy filter checks (DX11, DX12, case/slash variants, non-Civ6 rejection)
    assert(should_activate(
        "S:\\steamapps\\common\\Sid Meier's Civilization VI\\Base\\Binaries\\Win64Steam\\WINMM.dll",
        "s:/steamapps/common/Sid Meier's Civilization VI/Base/Binaries/Win64Steam/CivilizationVI.exe") == 1);
    assert(should_activate(
        "S:\\steamapps\\common\\Sid Meier's Civilization VI\\Base\\Binaries\\Win64Steam\\winmm.dll",
        "S:\\steamapps\\common\\Sid Meier's Civilization VI\\Base\\Binaries\\Win64Steam\\CivilizationVI_DX12.exe") == 1);
    assert(should_activate(
        "S:\\steamapps\\common\\Sid Meier's Civilization VI\\Base\\Binaries\\Win64Steam\\winmm.dll",
        "S:\\steamapps\\common\\Sid Meier's Civilization VI\\Base\\Binaries\\Win64Steam\\CrashReporter.exe") == 0);
    assert(should_activate(
        "C:\\Windows\\System32\\winmm.dll",
        "S:\\steamapps\\common\\Sid Meier's Civilization VI\\Base\\Binaries\\Win64Steam\\CivilizationVI.exe") == 0);
    printf("PASS  WinmmProxy dormancy checks (DX11, DX12, slash/case folding, non-Civ6 rejection)\n");
    return 0;
}
