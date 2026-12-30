// EntryTrampoline.S -- One-shot x64 EXE AddressOfEntryPoint bootstrap trampoline.
//
// Preserves ALL volatile Win64 registers (rax, rcx, rdx, r8..r11, xmm0..xmm3) and
// caller stack alignment, invokes WinmmProxy_OnExeEntryPoint() synchronously on the
// main thread (single-threaded, outside Loader Lock, before WinMain/DXVK/VKD3D/TBB),
// and tail-jumps to the restored original AddressOfEntryPoint returned in rax.
.intel_syntax noprefix
.text
.extern WinmmProxy_OnExeEntryPoint

.p2align 4
.globl __civ6_entry_trampoline
.seh_proc __civ6_entry_trampoline
__civ6_entry_trampoline:
    push rax
    .seh_pushreg rax
    push rcx
    .seh_pushreg rcx
    push rdx
    .seh_pushreg rdx
    push r8
    .seh_pushreg r8
    push r9
    .seh_pushreg r9
    push r10
    .seh_pushreg r10
    push r11
    .seh_pushreg r11
    sub rsp, 0x60
    .seh_stackalloc 0x60
    .seh_endprologue
    movaps xmmword ptr [rsp + 0x20], xmm0
    movaps xmmword ptr [rsp + 0x30], xmm1
    movaps xmmword ptr [rsp + 0x40], xmm2
    movaps xmmword ptr [rsp + 0x50], xmm3
    call WinmmProxy_OnExeEntryPoint
    movaps xmm3, xmmword ptr [rsp + 0x50]
    movaps xmm2, xmmword ptr [rsp + 0x40]
    movaps xmm1, xmmword ptr [rsp + 0x30]
    movaps xmm0, xmmword ptr [rsp + 0x20]
    add rsp, 0x60
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rcx
    xchg rax, qword ptr [rsp]
    ret
.seh_endproc
