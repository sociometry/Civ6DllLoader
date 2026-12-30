// SafeProbe.cpp -- Isolated `-fno-exceptions -Xclang -fasync-exceptions` TU.
// Pure POD memory probes: zero C++ objects, zero STL, guaranteed Windows x64 SEH.

#include <windows.h>
#include <cstring>
#include <string.h>

#include "SafeProbe.h"

namespace SafeProbe {

__declspec(noinline) bool TryReadPtr(const void* addr, void** out) {
    if (!addr || !out) return false;
    __try {
        *out = *reinterpret_cast<void* const volatile*>(addr);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *out = nullptr;
        return false;
    }
}

__declspec(noinline) bool TryWritePtr(void* dst, void* value) {
    if (!dst) return false;
    __try {
        *reinterpret_cast<void* volatile*>(dst) = value;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

__declspec(noinline) bool TryReadInt32(const void* addr, int32_t* out) {
    if (!addr || !out) return false;
    __try {
        *out = *reinterpret_cast<const volatile int32_t*>(addr);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *out = 0;
        return false;
    }
}

__declspec(noinline) bool TryReadRaw(const void* src, void* dst, size_t len, size_t maxLen) {
    if (!src || !dst || len == 0 || len > maxLen) return false;
    __try {
        memcpy(dst, src, len);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

__declspec(noinline) bool TryStrLenRaw(const char* s, size_t limit, size_t* outLen) {
    if (outLen) *outLen = 0;
    if (!s || limit == 0 || !outLen) return false;
    __try {
        const size_t n = strnlen(s, limit);
        if (n >= limit) return false;
        *outLen = n;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *outLen = 0;
        return false;
    }
}

}  // namespace SafeProbe
