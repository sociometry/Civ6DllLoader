// ProxyExports.cpp -- Civ6DllLoader forwarding exports (winmm.dll + aux version.dll).
//
// Proton/Wine compatible dynamic runtime forwarding:
//   Instead of PE export forwarder strings pointing to \\.\GLOBALROOT\SystemRoot\System32\...
//   (which Wine/Proton's ntdll loader does not resolve reliably), we export thin x64 tail-call
//   thunks (ProxyThunks.S + ProxyExports.def) that lazily load the real system32\winmm.dll
//   and system32\version.dll via GetSystemDirectoryW + LoadLibraryW on first call (outside
//   DllMain / loader lock) and jump directly to the real function.
//
// On MSVC builds without ProxyThunks.S, the original linker forwarders remain available via
// #if defined(_MSC_VER) && !defined(CIV6_USE_DYNAMIC_PROXY).

#include "pch.h"
#include <cstdint>
#include <string>

#if defined(_MSC_VER) && !defined(CIV6_USE_DYNAMIC_PROXY)
#define MAKE_EXPORT(name, ord) "/EXPORT:" name "=\\\\.\\\\GLOBALROOT\\\\SystemRoot\\\\System32\\\\winmm.dll." name ",@" #ord
#define MAKE_EXPORT_NONAME(name, ord) "/EXPORT:" name "=\\\\.\\\\GLOBALROOT\\\\SystemRoot\\\\System32\\\\winmm.dll.#" #ord ",@" #ord ",NONAME"
#define MAKE_AUX_EXPORT(name, ord) "/EXPORT:" name "=\\\\.\\\\GLOBALROOT\\\\SystemRoot\\\\System32\\\\version.dll." name ",@" #ord
#pragma comment(linker, MAKE_EXPORT_NONAME("__proxy2", 2))
#pragma comment(linker, MAKE_EXPORT("mciExecute", 3))
#pragma comment(linker, MAKE_EXPORT("CloseDriver", 4))
#pragma comment(linker, MAKE_EXPORT("DefDriverProc", 5))
#pragma comment(linker, MAKE_EXPORT("DriverCallback", 6))
#pragma comment(linker, MAKE_EXPORT("DrvGetModuleHandle", 7))
#pragma comment(linker, MAKE_EXPORT("GetDriverModuleHandle", 8))
#pragma comment(linker, MAKE_EXPORT("OpenDriver", 9))
#pragma comment(linker, MAKE_EXPORT("PlaySound", 10))
#pragma comment(linker, MAKE_EXPORT("PlaySoundA", 11))
#pragma comment(linker, MAKE_EXPORT("PlaySoundW", 12))
#pragma comment(linker, MAKE_EXPORT("SendDriverMessage", 13))
#pragma comment(linker, MAKE_EXPORT("WOWAppExit", 14))
#pragma comment(linker, MAKE_EXPORT("auxGetDevCapsA", 15))
#pragma comment(linker, MAKE_EXPORT("auxGetDevCapsW", 16))
#pragma comment(linker, MAKE_EXPORT("auxGetNumDevs", 17))
#pragma comment(linker, MAKE_EXPORT("auxGetVolume", 18))
#pragma comment(linker, MAKE_EXPORT("auxOutMessage", 19))
#pragma comment(linker, MAKE_EXPORT("auxSetVolume", 20))
#pragma comment(linker, MAKE_EXPORT("joyConfigChanged", 21))
#pragma comment(linker, MAKE_EXPORT("joyGetDevCapsA", 22))
#pragma comment(linker, MAKE_EXPORT("joyGetDevCapsW", 23))
#pragma comment(linker, MAKE_EXPORT("joyGetNumDevs", 24))
#pragma comment(linker, MAKE_EXPORT("joyGetPos", 25))
#pragma comment(linker, MAKE_EXPORT("joyGetPosEx", 26))
#pragma comment(linker, MAKE_EXPORT("joyGetThreshold", 27))
#pragma comment(linker, MAKE_EXPORT("joyReleaseCapture", 28))
#pragma comment(linker, MAKE_EXPORT("joySetCapture", 29))
#pragma comment(linker, MAKE_EXPORT("joySetThreshold", 30))
#pragma comment(linker, MAKE_EXPORT("mciDriverNotify", 31))
#pragma comment(linker, MAKE_EXPORT("mciDriverYield", 32))
#pragma comment(linker, MAKE_EXPORT("mciFreeCommandResource", 33))
#pragma comment(linker, MAKE_EXPORT("mciGetCreatorTask", 34))
#pragma comment(linker, MAKE_EXPORT("mciGetDeviceIDA", 35))
#pragma comment(linker, MAKE_EXPORT("mciGetDeviceIDFromElementIDA", 36))
#pragma comment(linker, MAKE_EXPORT("mciGetDeviceIDFromElementIDW", 37))
#pragma comment(linker, MAKE_EXPORT("mciGetDeviceIDW", 38))
#pragma comment(linker, MAKE_EXPORT("mciGetDriverData", 39))
#pragma comment(linker, MAKE_EXPORT("mciGetErrorStringA", 40))
#pragma comment(linker, MAKE_EXPORT("mciGetErrorStringW", 41))
#pragma comment(linker, MAKE_EXPORT("mciGetYieldProc", 42))
#pragma comment(linker, MAKE_EXPORT("mciLoadCommandResource", 43))
#pragma comment(linker, MAKE_EXPORT("mciSendCommandA", 44))
#pragma comment(linker, MAKE_EXPORT("mciSendCommandW", 45))
#pragma comment(linker, MAKE_EXPORT("mciSendStringA", 46))
#pragma comment(linker, MAKE_EXPORT("mciSendStringW", 47))
#pragma comment(linker, MAKE_EXPORT("mciSetDriverData", 48))
#pragma comment(linker, MAKE_EXPORT("mciSetYieldProc", 49))
#pragma comment(linker, MAKE_EXPORT("midiConnect", 50))
#pragma comment(linker, MAKE_EXPORT("midiDisconnect", 51))
#pragma comment(linker, MAKE_EXPORT("midiInAddBuffer", 52))
#pragma comment(linker, MAKE_EXPORT("midiInClose", 53))
#pragma comment(linker, MAKE_EXPORT("midiInGetDevCapsA", 54))
#pragma comment(linker, MAKE_EXPORT("midiInGetDevCapsW", 55))
#pragma comment(linker, MAKE_EXPORT("midiInGetErrorTextA", 56))
#pragma comment(linker, MAKE_EXPORT("midiInGetErrorTextW", 57))
#pragma comment(linker, MAKE_EXPORT("midiInGetID", 58))
#pragma comment(linker, MAKE_EXPORT("midiInGetNumDevs", 59))
#pragma comment(linker, MAKE_EXPORT("midiInMessage", 60))
#pragma comment(linker, MAKE_EXPORT("midiInOpen", 61))
#pragma comment(linker, MAKE_EXPORT("midiInPrepareHeader", 62))
#pragma comment(linker, MAKE_EXPORT("midiInReset", 63))
#pragma comment(linker, MAKE_EXPORT("midiInStart", 64))
#pragma comment(linker, MAKE_EXPORT("midiInStop", 65))
#pragma comment(linker, MAKE_EXPORT("midiInUnprepareHeader", 66))
#pragma comment(linker, MAKE_EXPORT("midiOutCacheDrumPatches", 67))
#pragma comment(linker, MAKE_EXPORT("midiOutCachePatches", 68))
#pragma comment(linker, MAKE_EXPORT("midiOutClose", 69))
#pragma comment(linker, MAKE_EXPORT("midiOutGetDevCapsA", 70))
#pragma comment(linker, MAKE_EXPORT("midiOutGetDevCapsW", 71))
#pragma comment(linker, MAKE_EXPORT("midiOutGetErrorTextA", 72))
#pragma comment(linker, MAKE_EXPORT("midiOutGetErrorTextW", 73))
#pragma comment(linker, MAKE_EXPORT("midiOutGetID", 74))
#pragma comment(linker, MAKE_EXPORT("midiOutGetNumDevs", 75))
#pragma comment(linker, MAKE_EXPORT("midiOutGetVolume", 76))
#pragma comment(linker, MAKE_EXPORT("midiOutLongMsg", 77))
#pragma comment(linker, MAKE_EXPORT("midiOutMessage", 78))
#pragma comment(linker, MAKE_EXPORT("midiOutOpen", 79))
#pragma comment(linker, MAKE_EXPORT("midiOutPrepareHeader", 80))
#pragma comment(linker, MAKE_EXPORT("midiOutReset", 81))
#pragma comment(linker, MAKE_EXPORT("midiOutSetVolume", 82))
#pragma comment(linker, MAKE_EXPORT("midiOutShortMsg", 83))
#pragma comment(linker, MAKE_EXPORT("midiOutUnprepareHeader", 84))
#pragma comment(linker, MAKE_EXPORT("midiStreamClose", 85))
#pragma comment(linker, MAKE_EXPORT("midiStreamOpen", 86))
#pragma comment(linker, MAKE_EXPORT("midiStreamOut", 87))
#pragma comment(linker, MAKE_EXPORT("midiStreamPause", 88))
#pragma comment(linker, MAKE_EXPORT("midiStreamPosition", 89))
#pragma comment(linker, MAKE_EXPORT("midiStreamProperty", 90))
#pragma comment(linker, MAKE_EXPORT("midiStreamRestart", 91))
#pragma comment(linker, MAKE_EXPORT("midiStreamStop", 92))
#pragma comment(linker, MAKE_EXPORT("mixerClose", 93))
#pragma comment(linker, MAKE_EXPORT("mixerGetControlDetailsA", 94))
#pragma comment(linker, MAKE_EXPORT("mixerGetControlDetailsW", 95))
#pragma comment(linker, MAKE_EXPORT("mixerGetDevCapsA", 96))
#pragma comment(linker, MAKE_EXPORT("mixerGetDevCapsW", 97))
#pragma comment(linker, MAKE_EXPORT("mixerGetID", 98))
#pragma comment(linker, MAKE_EXPORT("mixerGetLineControlsA", 99))
#pragma comment(linker, MAKE_EXPORT("mixerGetLineControlsW", 100))
#pragma comment(linker, MAKE_EXPORT("mixerGetLineInfoA", 101))
#pragma comment(linker, MAKE_EXPORT("mixerGetLineInfoW", 102))
#pragma comment(linker, MAKE_EXPORT("mixerGetNumDevs", 103))
#pragma comment(linker, MAKE_EXPORT("mixerMessage", 104))
#pragma comment(linker, MAKE_EXPORT("mixerOpen", 105))
#pragma comment(linker, MAKE_EXPORT("mixerSetControlDetails", 106))
#pragma comment(linker, MAKE_EXPORT("mmDrvInstall", 107))
#pragma comment(linker, MAKE_EXPORT("mmGetCurrentTask", 108))
#pragma comment(linker, MAKE_EXPORT("mmTaskBlock", 109))
#pragma comment(linker, MAKE_EXPORT("mmTaskCreate", 110))
#pragma comment(linker, MAKE_EXPORT("mmTaskSignal", 111))
#pragma comment(linker, MAKE_EXPORT("mmTaskYield", 112))
#pragma comment(linker, MAKE_EXPORT("mmioAdvance", 113))
#pragma comment(linker, MAKE_EXPORT("mmioAscend", 114))
#pragma comment(linker, MAKE_EXPORT("mmioClose", 115))
#pragma comment(linker, MAKE_EXPORT("mmioCreateChunk", 116))
#pragma comment(linker, MAKE_EXPORT("mmioDescend", 117))
#pragma comment(linker, MAKE_EXPORT("mmioFlush", 118))
#pragma comment(linker, MAKE_EXPORT("mmioGetInfo", 119))
#pragma comment(linker, MAKE_EXPORT("mmioInstallIOProcA", 120))
#pragma comment(linker, MAKE_EXPORT("mmioInstallIOProcW", 121))
#pragma comment(linker, MAKE_EXPORT("mmioOpenA", 122))
#pragma comment(linker, MAKE_EXPORT("mmioOpenW", 123))
#pragma comment(linker, MAKE_EXPORT("mmioRead", 124))
#pragma comment(linker, MAKE_EXPORT("mmioRenameA", 125))
#pragma comment(linker, MAKE_EXPORT("mmioRenameW", 126))
#pragma comment(linker, MAKE_EXPORT("mmioSeek", 127))
#pragma comment(linker, MAKE_EXPORT("mmioSendMessage", 128))
#pragma comment(linker, MAKE_EXPORT("mmioSetBuffer", 129))
#pragma comment(linker, MAKE_EXPORT("mmioSetInfo", 130))
#pragma comment(linker, MAKE_EXPORT("mmioStringToFOURCCA", 131))
#pragma comment(linker, MAKE_EXPORT("mmioStringToFOURCCW", 132))
#pragma comment(linker, MAKE_EXPORT("mmioWrite", 133))
#pragma comment(linker, MAKE_EXPORT("mmsystemGetVersion", 134))
#pragma comment(linker, MAKE_EXPORT("sndPlaySoundA", 135))
#pragma comment(linker, MAKE_EXPORT("sndPlaySoundW", 136))
#pragma comment(linker, MAKE_EXPORT("timeBeginPeriod", 137))
#pragma comment(linker, MAKE_EXPORT("timeEndPeriod", 138))
#pragma comment(linker, MAKE_EXPORT("timeGetDevCaps", 139))
#pragma comment(linker, MAKE_EXPORT("timeGetSystemTime", 140))
#pragma comment(linker, MAKE_EXPORT("timeGetTime", 141))
#pragma comment(linker, MAKE_EXPORT("timeKillEvent", 142))
#pragma comment(linker, MAKE_EXPORT("timeSetEvent", 143))
#pragma comment(linker, MAKE_EXPORT("waveInAddBuffer", 144))
#pragma comment(linker, MAKE_EXPORT("waveInClose", 145))
#pragma comment(linker, MAKE_EXPORT("waveInGetDevCapsA", 146))
#pragma comment(linker, MAKE_EXPORT("waveInGetDevCapsW", 147))
#pragma comment(linker, MAKE_EXPORT("waveInGetErrorTextA", 148))
#pragma comment(linker, MAKE_EXPORT("waveInGetErrorTextW", 149))
#pragma comment(linker, MAKE_EXPORT("waveInGetID", 150))
#pragma comment(linker, MAKE_EXPORT("waveInGetNumDevs", 151))
#pragma comment(linker, MAKE_EXPORT("waveInGetPosition", 152))
#pragma comment(linker, MAKE_EXPORT("waveInMessage", 153))
#pragma comment(linker, MAKE_EXPORT("waveInOpen", 154))
#pragma comment(linker, MAKE_EXPORT("waveInPrepareHeader", 155))
#pragma comment(linker, MAKE_EXPORT("waveInReset", 156))
#pragma comment(linker, MAKE_EXPORT("waveInStart", 157))
#pragma comment(linker, MAKE_EXPORT("waveInStop", 158))
#pragma comment(linker, MAKE_EXPORT("waveInUnprepareHeader", 159))
#pragma comment(linker, MAKE_EXPORT("waveOutBreakLoop", 160))
#pragma comment(linker, MAKE_EXPORT("waveOutClose", 161))
#pragma comment(linker, MAKE_EXPORT("waveOutGetDevCapsA", 162))
#pragma comment(linker, MAKE_EXPORT("waveOutGetDevCapsW", 163))
#pragma comment(linker, MAKE_EXPORT("waveOutGetErrorTextA", 164))
#pragma comment(linker, MAKE_EXPORT("waveOutGetErrorTextW", 165))
#pragma comment(linker, MAKE_EXPORT("waveOutGetID", 166))
#pragma comment(linker, MAKE_EXPORT("waveOutGetNumDevs", 167))
#pragma comment(linker, MAKE_EXPORT("waveOutGetPitch", 168))
#pragma comment(linker, MAKE_EXPORT("waveOutGetPlaybackRate", 169))
#pragma comment(linker, MAKE_EXPORT("waveOutGetPosition", 170))
#pragma comment(linker, MAKE_EXPORT("waveOutGetVolume", 171))
#pragma comment(linker, MAKE_EXPORT("waveOutMessage", 172))
#pragma comment(linker, MAKE_EXPORT("waveOutOpen", 173))
#pragma comment(linker, MAKE_EXPORT("waveOutPause", 174))
#pragma comment(linker, MAKE_EXPORT("waveOutPrepareHeader", 175))
#pragma comment(linker, MAKE_EXPORT("waveOutReset", 176))
#pragma comment(linker, MAKE_EXPORT("waveOutRestart", 177))
#pragma comment(linker, MAKE_EXPORT("waveOutSetPitch", 178))
#pragma comment(linker, MAKE_EXPORT("waveOutSetPlaybackRate", 179))
#pragma comment(linker, MAKE_EXPORT("waveOutSetVolume", 180))
#pragma comment(linker, MAKE_EXPORT("waveOutUnprepareHeader", 181))
#pragma comment(linker, MAKE_EXPORT("waveOutWrite", 182))
#pragma comment(linker, MAKE_AUX_EXPORT("GetFileVersionInfoA", 183))
#pragma comment(linker, MAKE_AUX_EXPORT("GetFileVersionInfoByHandle", 184))
#pragma comment(linker, MAKE_AUX_EXPORT("GetFileVersionInfoExA", 185))
#pragma comment(linker, MAKE_AUX_EXPORT("GetFileVersionInfoExW", 186))
#pragma comment(linker, MAKE_AUX_EXPORT("GetFileVersionInfoSizeA", 187))
#pragma comment(linker, MAKE_AUX_EXPORT("GetFileVersionInfoSizeExA", 188))
#pragma comment(linker, MAKE_AUX_EXPORT("GetFileVersionInfoSizeExW", 189))
#pragma comment(linker, MAKE_AUX_EXPORT("GetFileVersionInfoSizeW", 190))
#pragma comment(linker, MAKE_AUX_EXPORT("GetFileVersionInfoW", 191))
#pragma comment(linker, MAKE_AUX_EXPORT("VerFindFileA", 192))
#pragma comment(linker, MAKE_AUX_EXPORT("VerFindFileW", 193))
#pragma comment(linker, MAKE_AUX_EXPORT("VerInstallFileA", 194))
#pragma comment(linker, MAKE_AUX_EXPORT("VerInstallFileW", 195))
#pragma comment(linker, MAKE_AUX_EXPORT("VerLanguageNameA", 196))
#pragma comment(linker, MAKE_AUX_EXPORT("VerLanguageNameW", 197))
#pragma comment(linker, MAKE_AUX_EXPORT("VerQueryValueA", 198))
#pragma comment(linker, MAKE_AUX_EXPORT("VerQueryValueW", 199))
#else

namespace {

struct ProxySpec {
    const char* name;   // nullptr -> resolve by ordinal
    uint16_t ordinal;
    uint8_t libIndex;   // 0 = winmm.dll, 1 = version.dll
};

constexpr size_t kProxyCount = 198;

static const ProxySpec kProxySpecs[kProxyCount] = {
    { nullptr, 2, 0 },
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

static INIT_ONCE g_winmmOnce = INIT_ONCE_STATIC_INIT;
static INIT_ONCE g_versionOnce = INIT_ONCE_STATIC_INIT;
static HMODULE g_realWinmm = nullptr;
static HMODULE g_realVersion = nullptr;

static HMODULE LoadRealSystemDll(const wchar_t* dllName) {
    HMODULE self = nullptr;
    GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCWSTR>(&LoadRealSystemDll), &self);

    wchar_t sysDir[MAX_PATH]{};
    const UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return nullptr;

    std::wstring fullPath(sysDir, n);
    if (!fullPath.empty() && fullPath.back() != L'\\') fullPath.push_back(L'\\');
    fullPath += dllName;

    HMODULE mod = LoadLibraryW(fullPath.c_str());
    if (mod == self) {
        // Guard against accidental self-recursion if the loader resolves to our own image.
        return nullptr;
    }
    return mod;
}

static void PopulateLib(uint8_t libIndex, HMODULE mod);

static BOOL CALLBACK InitWinmmOnce(PINIT_ONCE, PVOID, PVOID*) {
    g_realWinmm = LoadRealSystemDll(L"winmm.dll");
    if (g_realWinmm) PopulateLib(0, g_realWinmm);
    return TRUE;
}

static BOOL CALLBACK InitVersionOnce(PINIT_ONCE, PVOID, PVOID*) {
    g_realVersion = LoadRealSystemDll(L"version.dll");
    if (g_realVersion) PopulateLib(1, g_realVersion);
    return TRUE;
}

}  // namespace

extern "C" void* g_civ6_proxy_ptrs[kProxyCount] = {};

namespace {

static void PopulateLib(uint8_t libIndex, HMODULE mod) {
    for (size_t i = 0; i < kProxyCount; ++i) {
        if (kProxySpecs[i].libIndex != libIndex) continue;
        FARPROC proc = kProxySpecs[i].name
            ? GetProcAddress(mod, kProxySpecs[i].name)
            : GetProcAddress(mod, MAKEINTRESOURCEA(kProxySpecs[i].ordinal));
        if (proc) {
            InterlockedExchangePointer(&g_civ6_proxy_ptrs[i], reinterpret_cast<void*>(proc));
        }
    }
}

}  // namespace

extern "C" void* ProxyResolveSlot(uint32_t idx) {
    if (idx >= kProxyCount) return nullptr;
    if (kProxySpecs[idx].libIndex == 0) {
        InitOnceExecuteOnce(&g_winmmOnce, InitWinmmOnce, nullptr, nullptr);
    } else {
        InitOnceExecuteOnce(&g_versionOnce, InitVersionOnce, nullptr, nullptr);
    }
    return g_civ6_proxy_ptrs[idx];
}

#endif
