#pragma once
#include <windows.h>
#include <stdint.h>

#pragma pack(push, 1)

typedef struct _JMP_REL_SHORT {
    UINT8  opcode;   /* EB: JMP rel8 */
    UINT8  operand;
} JMP_REL_SHORT, *PJMP_REL_SHORT;

typedef struct _JMP_REL {
    UINT8  opcode;   /* E9: JMP rel32 */
    UINT32 operand;
} JMP_REL, *PJMP_REL;

typedef struct _CALL_ABS {
    UINT8  opcode0;  /* FF15 00000002: CALL [RIP+2] */
    UINT8  opcode1;
    UINT32 dummy0;
    UINT8  dummy1;   /* EB 08: JMP +8 */
    UINT8  dummy2;
    UINT64 address;
} CALL_ABS;

typedef struct _JMP_ABS {
    UINT8  opcode0;  /* FF25 00000000: JMP [RIP+0] */
    UINT8  opcode1;
    UINT32 dummy;
    UINT64 address;
} JMP_ABS, *PJMP_ABS;

typedef struct _JCC_ABS {
    UINT8  opcode;   /* 7* 0E: Jcc +14 */
    UINT8  dummy0;
    UINT8  dummy1;   /* FF25 00000000: JMP [RIP+0] */
    UINT8  dummy2;
    UINT32 dummy3;
    UINT64 address;
} JCC_ABS;

#pragma pack(pop)

typedef struct _TRAMPOLINE {
    LPVOID pTarget;
    LPVOID pDetour;
    LPVOID pTrampoline;
    LPVOID pRelay;
    BOOL   patchAbove;
    UINT   nIP;
    UINT8  oldIPs[8];
    UINT8  newIPs[8];
} TRAMPOLINE, *PTRAMPOLINE;

BOOL CreateTrampolineFunction(PTRAMPOLINE ct);
