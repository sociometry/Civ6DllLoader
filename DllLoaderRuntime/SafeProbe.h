#pragma once
// SafeProbe.h -- Leaf SEH memory probes compiled in an isolated
// `-fno-exceptions -Xclang -fasync-exceptions` translation unit.
//
// Why this exists:
//   Under Clang + MinGW-w64 without `-fasync-exceptions`, LLVM does not emit
//   Windows x64 SEH exception edges for non-call memory dereferences inside
//   `__try/__except` blocks, silently stripping the `__C_specific_handler`
//   frame and turning bad-pointer probes into unhandled Access Violations.
//   Isolating all pure memory probes into `SafeProbe.cpp` (zero C++ exceptions)
//   avoids the LLVM C++/SEH SimplifyCFG ICE while guaranteeing real SEH unwind
//   tables for every probe.

#include <cstddef>
#include <cstdint>

namespace SafeProbe {

__declspec(noinline) bool TryReadPtr(const void* addr, void** out);
__declspec(noinline) bool TryWritePtr(void* dst, void* value);
__declspec(noinline) bool TryReadInt32(const void* addr, int32_t* out);
__declspec(noinline) bool TryReadRaw(const void* src, void* dst, size_t len, size_t maxLen);
__declspec(noinline) bool TryStrLenRaw(const char* s, size_t limit, size_t* outLen);

}  // namespace SafeProbe
