/*
 * Self-contained x64 MinHook memory buffer allocator (within +/-1 GiB of target).
 * Compatible with DllLoaderRuntime/MinHook.h and third-party/hde/hde64.c.
 */
#pragma once
#include <windows.h>

#define MEMORY_SLOT_SIZE 64

VOID   InitializeBuffer(VOID);
VOID   UninitializeBuffer(VOID);
LPVOID AllocateBuffer(LPVOID pOrigin);
VOID   FreeBuffer(LPVOID pBuffer);
BOOL   IsExecutableAddress(LPVOID pAddress);
