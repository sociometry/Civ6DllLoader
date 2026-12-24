#include "pch.h"

#include "PristineImage.h"

#include <windows.h>
#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "ImageAddress.h"
#include "Runtime.h"
#include "../common/Logger.h"

namespace PristineImage {
namespace {

constexpr unsigned kMaxImages = 8;          // 索引 = HookImageId
constexpr size_t kMaxFileBytes = 64u << 20; // 防呆上限

// 一个映像的磁盘视图。
struct ImageView {
    bool loaded = false;        // 已尝试过加载（成功或永久失败都置位，避免重复 I/O）
    bool usable = false;        // 加载 + 头校验通过
    std::vector<uint8_t> file;  // 整个文件字节（保留到第一次取段，随后释放）
    bool fileDropped = false;
    std::vector<uintptr_t> sectionRvas;
    std::vector<size_t> sectionSizes;
    std::vector<size_t> sectionOffsets;   // 在 file 里的偏移（0 = 无 raw 数据）
    std::vector<int8_t> sectionState;     // -1 未验 / 0 与内存不同 / 1 可用
    std::vector<std::vector<uint8_t>> sectionBytes;  // 校验通过的段字节
};

std::mutex g_mutex;
ImageView g_views[kMaxImages];

ImageView* ViewFor(HookImageId image) {
    const unsigned i = static_cast<unsigned>(image);
    if (i >= kMaxImages) return nullptr;
    return &g_views[i];
}

bool ModulePath(HookImageId image, std::wstring* out) {
    HMODULE module = nullptr;
    if (image == kHookImageExeDx11 || image == kHookImageExeDx12) {
        module = GetModuleHandleW(nullptr);
    } else {
        HookImageInfo info{ sizeof(HookImageInfo) };
        if (!ImageAddress::GetInfo(image, &info) || !info.base) return false;
        module = reinterpret_cast<HMODULE>(info.base);
    }
    if (!module) return false;
    wchar_t buf[MAX_PATH * 2]{};
    const DWORD n = GetModuleFileNameW(module, buf, static_cast<DWORD>(std::size(buf)));
    if (n == 0 || n >= std::size(buf)) return false;
    out->assign(buf, n);
    return true;
}

bool ReadWholeFile(const std::wstring& path, std::vector<uint8_t>* out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    bool ok = GetFileSizeEx(h, &size) != FALSE &&
              size.QuadPart > 0 &&
              static_cast<uint64_t>(size.QuadPart) <= kMaxFileBytes;
    if (ok) {
        out->resize(static_cast<size_t>(size.QuadPart));
        size_t done = 0;
        while (done < out->size()) {
            DWORD got = 0;
            const DWORD want = static_cast<DWORD>(
                std::min<size_t>(out->size() - done, 1u << 20));
            if (!ReadFile(h, out->data() + done, want, &got, nullptr) || got == 0) {
                ok = false;
                break;
            }
            done += got;
        }
    }
    CloseHandle(h);
    if (!ok) out->clear();
    return ok;
}

// 建视图：读文件、校验头身份与段表、切片。失败置 loaded=true/usable=false。
void Build(ImageView* view, HookImageId image) {
    view->loaded = true;
    view->usable = false;

    std::wstring path;
    if (!ModulePath(image, &path)) return;
    if (!ReadWholeFile(path, &view->file)) {
        Logger::Warn("PristineImage: cannot read \"%ls\" (image=%u); memory scan only",
            path.c_str(), static_cast<unsigned>(image));
        return;
    }

    HookImageInfo info{ sizeof(HookImageInfo) };
    if (!ImageAddress::GetInfo(image, &info) || !info.base) return;
    const auto* memBase = reinterpret_cast<const uint8_t*>(info.base);

    const size_t fsz = view->file.size();
    if (fsz < sizeof(IMAGE_DOS_HEADER)) return;
    const auto* fd = reinterpret_cast<const IMAGE_DOS_HEADER*>(view->file.data());
    if (fd->e_magic != IMAGE_DOS_SIGNATURE) return;
    if (static_cast<size_t>(fd->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > fsz) return;
    const auto* fn = reinterpret_cast<const IMAGE_NT_HEADERS*>(view->file.data() + fd->e_lfanew);
    if (fn->Signature != IMAGE_NT_SIGNATURE) return;

    const auto* md = reinterpret_cast<const IMAGE_DOS_HEADER*>(memBase);
    if (md->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* mn = reinterpret_cast<const IMAGE_NT_HEADERS*>(memBase + md->e_lfanew);
    if (mn->Signature != IMAGE_NT_SIGNATURE) return;

    // 不变式 1：同一份二进制。
    if (fn->FileHeader.TimeDateStamp != mn->FileHeader.TimeDateStamp ||
        fn->OptionalHeader.SizeOfImage != mn->OptionalHeader.SizeOfImage ||
        fn->FileHeader.NumberOfSections != mn->FileHeader.NumberOfSections) {
        Logger::Warn("PristineImage: file/loaded identity differs (image=%u, ts 0x%08X vs 0x%08X); "
            "memory scan only", static_cast<unsigned>(image),
            fn->FileHeader.TimeDateStamp, mn->FileHeader.TimeDateStamp);
        return;
    }

    // 不变式 2：段表逐项一致。
    const IMAGE_SECTION_HEADER* fs = IMAGE_FIRST_SECTION(fn);
    const IMAGE_SECTION_HEADER* ms = IMAGE_FIRST_SECTION(mn);
    const WORD count = fn->FileHeader.NumberOfSections;
    view->sectionRvas.resize(count);
    view->sectionSizes.resize(count);
    view->sectionOffsets.resize(count);
    view->sectionState.assign(count, -1);
    view->sectionBytes.resize(count);

    for (WORD i = 0; i < count; ++i) {
        if (fs[i].VirtualAddress != ms[i].VirtualAddress ||
            fs[i].SizeOfRawData != ms[i].SizeOfRawData ||
            fs[i].Misc.VirtualSize != ms[i].Misc.VirtualSize) {
            Logger::Warn("PristineImage: section %u layout differs (image=%u); memory scan only",
                static_cast<unsigned>(i), static_cast<unsigned>(image));
            view->sectionRvas.clear();
            return;
        }
        view->sectionRvas[i] = fs[i].VirtualAddress;
        view->sectionSizes[i] = fs[i].SizeOfRawData;
        const size_t off = fs[i].PointerToRawData;
        const size_t len = fs[i].SizeOfRawData;
        view->sectionOffsets[i] =
            (off && len && off + len <= fsz) ? off : 0;
    }

    view->usable = true;
    Logger::Log("PristineImage: loaded \"%ls\" for image=%u (%zu sections, %zu bytes)",
        path.c_str(), static_cast<unsigned>(image), count, fsz);
}

}  // namespace

bool GetSectionByRva(HookImageId image, uintptr_t sectionRva, size_t needBytes,
                     const uint8_t** outBytes, size_t* outSize) {
    if (!outBytes || !outSize) return false;
    *outBytes = nullptr;
    *outSize = 0;

    ImageView* view = ViewFor(image);
    if (!view) return false;

    std::lock_guard<std::mutex> lock(g_mutex);

    if (!view->loaded) Build(view, image);
    if (!view->usable) return false;

    size_t idx = view->sectionRvas.size();
    for (size_t i = 0; i < view->sectionRvas.size(); ++i) {
        if (view->sectionRvas[i] == sectionRva) { idx = i; break; }
    }
    if (idx == view->sectionRvas.size()) return false;

    if (view->sectionState[idx] < 0) {
        // 不变式 3：这一段在磁盘与内存里必须逐字节相同。
        // 只校验"调用方实际要扫的那一段"（needBytes 由调用方按内存扫描范围算好），
        // 避免 rawsize 超出映像余量时多比内存、误判成不可用。
        HookImageInfo info{ sizeof(HookImageInfo) };
        const size_t segSize = view->sectionSizes[idx];
        bool ok = view->sectionOffsets[idx] != 0 && segSize != 0 &&
                  ImageAddress::GetInfo(image, &info) && info.base != 0;
        if (ok) {
            const size_t cmpLen = segSize;   // 先按整段比对，失败再降级为按需比对
            const uint8_t* mem = reinterpret_cast<const uint8_t*>(info.base) + sectionRva;
            const uint8_t* disk = view->file.data() + view->sectionOffsets[idx];
            if (Runtime::IsReadableSpan(mem, cmpLen) &&
                std::memcmp(mem, disk, cmpLen) == 0) {
                view->sectionBytes[idx].assign(disk, disk + segSize);
                view->sectionState[idx] = 1;
            } else {
                ok = false;
            }
        }
        if (!ok) {
            view->sectionState[idx] = 0;
            Logger::Warn("PristineImage: section rva=0x%llX differs between file and memory "
                "(image=%u); memory scan only",
                static_cast<unsigned long long>(sectionRva), static_cast<unsigned>(image));
            if (sectionRva == 0x1000) {
                bool anyPopulated = false;
                for (size_t i = 0; i < view->sectionBytes.size(); ++i) {
                    if (!view->sectionBytes[i].empty()) {
                        anyPopulated = true;
                        break;
                    }
                }
                if (!anyPopulated && !view->file.empty()) {
                    std::vector<uint8_t>().swap(view->file);
                    view->fileDropped = true;
                    view->usable = false;
                }
            }
        }
    }

    if (view->sectionState[idx] != 1) return false;
    if (view->sectionBytes[idx].size() < needBytes) return false;
    *outBytes = view->sectionBytes[idx].data();
    *outSize = view->sectionBytes[idx].size();
    return true;
}

void Reset(HookImageId image) {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (image == kHookImageInvalid) {
        for (auto& v : g_views) v = ImageView{};
        return;
    }
    ImageView* view = ViewFor(image);
    if (view) *view = ImageView{};
}

}  // namespace PristineImage
