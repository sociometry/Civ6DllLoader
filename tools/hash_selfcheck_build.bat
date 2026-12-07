@echo off
rem 构建 tools/hash_selfcheck.exe（依赖 DllLoaderRuntime/NormHash.cpp 与 HDE）
call "E:\VisualStudio\Products\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul
cd /d "%~dp0.."
cl /nologo /O2 /EHsc /std:c++17 /utf-8 /I DllLoaderRuntime /Fe:tools\hash_selfcheck.exe ^
   tools\hash_selfcheck.cpp DllLoaderRuntime\NormHash.cpp third_party\hde\hde64.c ^
   /Fo:%TEMP%\ /link /SUBSYSTEM:CONSOLE
echo ===HASH_SELFCHECK %ERRORLEVEL%
