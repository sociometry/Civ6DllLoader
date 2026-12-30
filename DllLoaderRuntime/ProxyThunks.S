// ProxyThunks.S -- x64 tail-call thunks for winmm.dll / version.dll forwarding.
// Fast path: 3 instructions, zero stack modification, preserves all Win64 argument regs.
// Cold path: saves volatile arg regs (rcx,rdx,r8,r9,r10,r11,xmm0..3), resolves via
//            ProxyResolveSlot(idx), restores all regs, and tail-jumps to real target.
.intel_syntax noprefix
.text
.extern g_civ6_proxy_ptrs
.extern ProxyResolveSlot

.p2align 4
.globl __civ6_proxy_resolve_trampoline
.seh_proc __civ6_proxy_resolve_trampoline
__civ6_proxy_resolve_trampoline:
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
    sub rsp, 0x68
    .seh_stackalloc 0x68
    .seh_endprologue
    movaps xmmword ptr [rsp + 0x20], xmm0
    movaps xmmword ptr [rsp + 0x30], xmm1
    movaps xmmword ptr [rsp + 0x40], xmm2
    movaps xmmword ptr [rsp + 0x50], xmm3
    mov ecx, eax
    call ProxyResolveSlot
    movaps xmm3, xmmword ptr [rsp + 0x50]
    movaps xmm2, xmmword ptr [rsp + 0x40]
    movaps xmm1, xmmword ptr [rsp + 0x30]
    movaps xmm0, xmmword ptr [rsp + 0x20]
    add rsp, 0x68
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rcx
    test rax, rax
    jz .Lproxy_null
    jmp rax
.Lproxy_null:
    ret
.seh_endproc

.globl __civ6_proxy_stub_0
__civ6_proxy_stub_0:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 0]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 0
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_1
__civ6_proxy_stub_1:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 8]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 1
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_2
__civ6_proxy_stub_2:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 16]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 2
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_3
__civ6_proxy_stub_3:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 24]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 3
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_4
__civ6_proxy_stub_4:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 32]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 4
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_5
__civ6_proxy_stub_5:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 40]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 5
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_6
__civ6_proxy_stub_6:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 48]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 6
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_7
__civ6_proxy_stub_7:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 56]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 7
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_8
__civ6_proxy_stub_8:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 64]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 8
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_9
__civ6_proxy_stub_9:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 72]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 9
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_10
__civ6_proxy_stub_10:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 80]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 10
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_11
__civ6_proxy_stub_11:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 88]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 11
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_12
__civ6_proxy_stub_12:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 96]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 12
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_13
__civ6_proxy_stub_13:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 104]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 13
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_14
__civ6_proxy_stub_14:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 112]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 14
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_15
__civ6_proxy_stub_15:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 120]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 15
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_16
__civ6_proxy_stub_16:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 128]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 16
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_17
__civ6_proxy_stub_17:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 136]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 17
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_18
__civ6_proxy_stub_18:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 144]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 18
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_19
__civ6_proxy_stub_19:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 152]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 19
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_20
__civ6_proxy_stub_20:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 160]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 20
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_21
__civ6_proxy_stub_21:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 168]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 21
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_22
__civ6_proxy_stub_22:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 176]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 22
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_23
__civ6_proxy_stub_23:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 184]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 23
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_24
__civ6_proxy_stub_24:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 192]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 24
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_25
__civ6_proxy_stub_25:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 200]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 25
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_26
__civ6_proxy_stub_26:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 208]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 26
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_27
__civ6_proxy_stub_27:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 216]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 27
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_28
__civ6_proxy_stub_28:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 224]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 28
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_29
__civ6_proxy_stub_29:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 232]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 29
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_30
__civ6_proxy_stub_30:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 240]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 30
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_31
__civ6_proxy_stub_31:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 248]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 31
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_32
__civ6_proxy_stub_32:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 256]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 32
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_33
__civ6_proxy_stub_33:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 264]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 33
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_34
__civ6_proxy_stub_34:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 272]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 34
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_35
__civ6_proxy_stub_35:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 280]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 35
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_36
__civ6_proxy_stub_36:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 288]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 36
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_37
__civ6_proxy_stub_37:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 296]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 37
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_38
__civ6_proxy_stub_38:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 304]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 38
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_39
__civ6_proxy_stub_39:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 312]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 39
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_40
__civ6_proxy_stub_40:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 320]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 40
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_41
__civ6_proxy_stub_41:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 328]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 41
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_42
__civ6_proxy_stub_42:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 336]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 42
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_43
__civ6_proxy_stub_43:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 344]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 43
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_44
__civ6_proxy_stub_44:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 352]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 44
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_45
__civ6_proxy_stub_45:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 360]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 45
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_46
__civ6_proxy_stub_46:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 368]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 46
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_47
__civ6_proxy_stub_47:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 376]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 47
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_48
__civ6_proxy_stub_48:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 384]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 48
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_49
__civ6_proxy_stub_49:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 392]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 49
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_50
__civ6_proxy_stub_50:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 400]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 50
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_51
__civ6_proxy_stub_51:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 408]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 51
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_52
__civ6_proxy_stub_52:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 416]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 52
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_53
__civ6_proxy_stub_53:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 424]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 53
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_54
__civ6_proxy_stub_54:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 432]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 54
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_55
__civ6_proxy_stub_55:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 440]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 55
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_56
__civ6_proxy_stub_56:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 448]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 56
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_57
__civ6_proxy_stub_57:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 456]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 57
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_58
__civ6_proxy_stub_58:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 464]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 58
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_59
__civ6_proxy_stub_59:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 472]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 59
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_60
__civ6_proxy_stub_60:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 480]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 60
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_61
__civ6_proxy_stub_61:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 488]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 61
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_62
__civ6_proxy_stub_62:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 496]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 62
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_63
__civ6_proxy_stub_63:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 504]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 63
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_64
__civ6_proxy_stub_64:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 512]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 64
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_65
__civ6_proxy_stub_65:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 520]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 65
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_66
__civ6_proxy_stub_66:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 528]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 66
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_67
__civ6_proxy_stub_67:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 536]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 67
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_68
__civ6_proxy_stub_68:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 544]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 68
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_69
__civ6_proxy_stub_69:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 552]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 69
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_70
__civ6_proxy_stub_70:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 560]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 70
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_71
__civ6_proxy_stub_71:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 568]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 71
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_72
__civ6_proxy_stub_72:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 576]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 72
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_73
__civ6_proxy_stub_73:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 584]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 73
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_74
__civ6_proxy_stub_74:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 592]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 74
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_75
__civ6_proxy_stub_75:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 600]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 75
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_76
__civ6_proxy_stub_76:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 608]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 76
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_77
__civ6_proxy_stub_77:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 616]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 77
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_78
__civ6_proxy_stub_78:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 624]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 78
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_79
__civ6_proxy_stub_79:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 632]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 79
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_80
__civ6_proxy_stub_80:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 640]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 80
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_81
__civ6_proxy_stub_81:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 648]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 81
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_82
__civ6_proxy_stub_82:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 656]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 82
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_83
__civ6_proxy_stub_83:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 664]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 83
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_84
__civ6_proxy_stub_84:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 672]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 84
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_85
__civ6_proxy_stub_85:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 680]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 85
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_86
__civ6_proxy_stub_86:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 688]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 86
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_87
__civ6_proxy_stub_87:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 696]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 87
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_88
__civ6_proxy_stub_88:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 704]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 88
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_89
__civ6_proxy_stub_89:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 712]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 89
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_90
__civ6_proxy_stub_90:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 720]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 90
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_91
__civ6_proxy_stub_91:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 728]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 91
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_92
__civ6_proxy_stub_92:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 736]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 92
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_93
__civ6_proxy_stub_93:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 744]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 93
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_94
__civ6_proxy_stub_94:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 752]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 94
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_95
__civ6_proxy_stub_95:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 760]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 95
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_96
__civ6_proxy_stub_96:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 768]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 96
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_97
__civ6_proxy_stub_97:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 776]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 97
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_98
__civ6_proxy_stub_98:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 784]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 98
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_99
__civ6_proxy_stub_99:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 792]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 99
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_100
__civ6_proxy_stub_100:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 800]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 100
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_101
__civ6_proxy_stub_101:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 808]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 101
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_102
__civ6_proxy_stub_102:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 816]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 102
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_103
__civ6_proxy_stub_103:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 824]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 103
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_104
__civ6_proxy_stub_104:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 832]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 104
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_105
__civ6_proxy_stub_105:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 840]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 105
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_106
__civ6_proxy_stub_106:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 848]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 106
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_107
__civ6_proxy_stub_107:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 856]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 107
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_108
__civ6_proxy_stub_108:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 864]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 108
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_109
__civ6_proxy_stub_109:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 872]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 109
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_110
__civ6_proxy_stub_110:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 880]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 110
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_111
__civ6_proxy_stub_111:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 888]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 111
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_112
__civ6_proxy_stub_112:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 896]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 112
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_113
__civ6_proxy_stub_113:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 904]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 113
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_114
__civ6_proxy_stub_114:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 912]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 114
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_115
__civ6_proxy_stub_115:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 920]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 115
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_116
__civ6_proxy_stub_116:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 928]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 116
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_117
__civ6_proxy_stub_117:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 936]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 117
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_118
__civ6_proxy_stub_118:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 944]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 118
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_119
__civ6_proxy_stub_119:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 952]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 119
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_120
__civ6_proxy_stub_120:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 960]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 120
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_121
__civ6_proxy_stub_121:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 968]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 121
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_122
__civ6_proxy_stub_122:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 976]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 122
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_123
__civ6_proxy_stub_123:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 984]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 123
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_124
__civ6_proxy_stub_124:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 992]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 124
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_125
__civ6_proxy_stub_125:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1000]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 125
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_126
__civ6_proxy_stub_126:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1008]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 126
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_127
__civ6_proxy_stub_127:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1016]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 127
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_128
__civ6_proxy_stub_128:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1024]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 128
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_129
__civ6_proxy_stub_129:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1032]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 129
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_130
__civ6_proxy_stub_130:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1040]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 130
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_131
__civ6_proxy_stub_131:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1048]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 131
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_132
__civ6_proxy_stub_132:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1056]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 132
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_133
__civ6_proxy_stub_133:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1064]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 133
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_134
__civ6_proxy_stub_134:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1072]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 134
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_135
__civ6_proxy_stub_135:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1080]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 135
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_136
__civ6_proxy_stub_136:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1088]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 136
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_137
__civ6_proxy_stub_137:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1096]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 137
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_138
__civ6_proxy_stub_138:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1104]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 138
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_139
__civ6_proxy_stub_139:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1112]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 139
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_140
__civ6_proxy_stub_140:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1120]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 140
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_141
__civ6_proxy_stub_141:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1128]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 141
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_142
__civ6_proxy_stub_142:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1136]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 142
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_143
__civ6_proxy_stub_143:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1144]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 143
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_144
__civ6_proxy_stub_144:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1152]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 144
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_145
__civ6_proxy_stub_145:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1160]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 145
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_146
__civ6_proxy_stub_146:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1168]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 146
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_147
__civ6_proxy_stub_147:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1176]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 147
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_148
__civ6_proxy_stub_148:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1184]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 148
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_149
__civ6_proxy_stub_149:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1192]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 149
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_150
__civ6_proxy_stub_150:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1200]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 150
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_151
__civ6_proxy_stub_151:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1208]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 151
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_152
__civ6_proxy_stub_152:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1216]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 152
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_153
__civ6_proxy_stub_153:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1224]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 153
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_154
__civ6_proxy_stub_154:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1232]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 154
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_155
__civ6_proxy_stub_155:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1240]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 155
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_156
__civ6_proxy_stub_156:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1248]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 156
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_157
__civ6_proxy_stub_157:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1256]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 157
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_158
__civ6_proxy_stub_158:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1264]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 158
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_159
__civ6_proxy_stub_159:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1272]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 159
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_160
__civ6_proxy_stub_160:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1280]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 160
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_161
__civ6_proxy_stub_161:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1288]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 161
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_162
__civ6_proxy_stub_162:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1296]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 162
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_163
__civ6_proxy_stub_163:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1304]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 163
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_164
__civ6_proxy_stub_164:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1312]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 164
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_165
__civ6_proxy_stub_165:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1320]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 165
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_166
__civ6_proxy_stub_166:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1328]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 166
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_167
__civ6_proxy_stub_167:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1336]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 167
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_168
__civ6_proxy_stub_168:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1344]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 168
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_169
__civ6_proxy_stub_169:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1352]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 169
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_170
__civ6_proxy_stub_170:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1360]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 170
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_171
__civ6_proxy_stub_171:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1368]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 171
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_172
__civ6_proxy_stub_172:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1376]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 172
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_173
__civ6_proxy_stub_173:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1384]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 173
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_174
__civ6_proxy_stub_174:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1392]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 174
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_175
__civ6_proxy_stub_175:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1400]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 175
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_176
__civ6_proxy_stub_176:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1408]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 176
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_177
__civ6_proxy_stub_177:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1416]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 177
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_178
__civ6_proxy_stub_178:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1424]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 178
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_179
__civ6_proxy_stub_179:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1432]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 179
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_180
__civ6_proxy_stub_180:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1440]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 180
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_181
__civ6_proxy_stub_181:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1448]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 181
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_182
__civ6_proxy_stub_182:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1456]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 182
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_183
__civ6_proxy_stub_183:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1464]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 183
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_184
__civ6_proxy_stub_184:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1472]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 184
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_185
__civ6_proxy_stub_185:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1480]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 185
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_186
__civ6_proxy_stub_186:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1488]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 186
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_187
__civ6_proxy_stub_187:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1496]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 187
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_188
__civ6_proxy_stub_188:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1504]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 188
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_189
__civ6_proxy_stub_189:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1512]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 189
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_190
__civ6_proxy_stub_190:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1520]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 190
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_191
__civ6_proxy_stub_191:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1528]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 191
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_192
__civ6_proxy_stub_192:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1536]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 192
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_193
__civ6_proxy_stub_193:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1544]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 193
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_194
__civ6_proxy_stub_194:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1552]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 194
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_195
__civ6_proxy_stub_195:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1560]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 195
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_196
__civ6_proxy_stub_196:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1568]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 196
    jmp __civ6_proxy_resolve_trampoline
.globl __civ6_proxy_stub_197
__civ6_proxy_stub_197:
    mov rax, qword ptr [rip + g_civ6_proxy_ptrs + 1576]
    test rax, rax
    jz 1f
    jmp rax
1:
    mov eax, 197
    jmp __civ6_proxy_resolve_trampoline
