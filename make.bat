@echo off
setlocal enabledelayedexpansion

:: =============================================================================
::  Chrome Unlocker  v2.0.0  Build System
::  Chromium App-Bound Encryption extraction - x64 / ARM64
:: =============================================================================

set "BUILD_DIR=build"
set "SRC_DIR=src"
set "LIBS_DIR=libs"
set "FINAL_EXE_NAME=chrome_unlocker.exe"
set "PAYLOAD_DLL_NAME=chrome_decrypt.dll"
set "ENCRYPTOR_EXE_NAME=encryptor.exe"
set "PAYLOAD_HEADER=payload_data.hpp"

:: Compiler Flags
set "CFLAGS_COMMON=/nologo /W3 /WX- /O1 /Os /MT /GS- /Gy /GL /GR- /Gw /Zc:threadSafeInit-"
set "CFLAGS_CPP=/std:c++17 /EHsc"
set "CFLAGS_SQLITE=/nologo /W0 /O1 /Os /MT /GS- /Gy /GL /DSQLITE_OMIT_LOAD_EXTENSION"

:: Linker Flags
set "LFLAGS_COMMON=/NOLOGO /LTCG /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT /INCREMENTAL:NO"
set "LFLAGS_MERGE=/MERGE:.rdata=.text"

:: Colors
for /f %%a in ('echo prompt $E ^| cmd') do set "ESC=%%a"
set "C_RESET=%ESC%[0m"
set "C_RED=%ESC%[91m"
set "C_GREEN=%ESC%[92m"
set "C_YELLOW=%ESC%[93m"
set "C_CYAN=%ESC%[96m"
set "C_DIM=%ESC%[90m"

:: =============================================================================
::  Entry point
:: =============================================================================

if /i "%~1"=="build_encryptor_only" goto :build_encryptor
if /i "%~1"=="build_target_only" goto :build_target
if /i "%~1"=="clean" goto :clean

:full_build
call :banner
call :check_env || goto :fail
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"
call :compile_sqlite || goto :fail
call :compile_payload || goto :fail
call :compile_encryptor || goto :fail
call :encrypt_payload || goto :fail
call :compile_injector || goto :fail
goto :success

:build_encryptor
call :banner
call :check_env || goto :fail
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"
call :compile_sqlite || goto :fail
echo %C_DIM%  ^> ChaCha20%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /c "%SRC_DIR%\crypto\chacha20.cpp" /Fo"%BUILD_DIR%\chacha20.obj"
if errorlevel 1 exit /b 1
call :compile_encryptor || goto :fail
call :ok "Encryptor built: %BUILD_DIR%\%ENCRYPTOR_EXE_NAME%"
goto :eof

:build_target
call :banner
call :check_env || goto :fail
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"
call :compile_sqlite || goto :fail
call :compile_payload || goto :fail
call :encrypt_payload || goto :fail
call :compile_injector || goto :fail
call :done
goto :eof

:clean
echo.
echo %C_CYAN%  Chrome Unlocker - clean%RESET%
echo %C_DIM%  ------------------------------------------------%RESET%
call :info "Removing build artifacts"
if exist "%BUILD_DIR%" rd /s /q "%BUILD_DIR%"
if exist "%FINAL_EXE_NAME%" del /q "%FINAL_EXE_NAME%"
call :ok "Clean complete"
goto :eof

:: =============================================================================
::  Build subroutines
:: =============================================================================

:compile_sqlite
call :step "1/5" "SQLite3"
echo %C_DIM%  ^> compiling sqlite3.c%C_RESET%
cl %CFLAGS_SQLITE% /c "%LIBS_DIR%\sqlite\sqlite3.c" /Fo"%BUILD_DIR%\sqlite3.obj" 2>nul
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> creating sqlite3.lib%C_RESET%
lib /NOLOGO /LTCG /OUT:"%BUILD_DIR%\sqlite3.lib" "%BUILD_DIR%\sqlite3.obj" >nul
if errorlevel 1 exit /b 1
call :ok "SQLite3 library ready"
goto :eof

:compile_payload
call :step "2/5" "Payload DLL"
echo %C_DIM%  ^> bootstrap%C_RESET%
cl %CFLAGS_COMMON% /std:c++17 /EHs-c- /c "%SRC_DIR%\sys\bootstrap.cpp" /Fo"%BUILD_DIR%\bootstrap.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> payload main%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /I"%LIBS_DIR%\sqlite" /c "%SRC_DIR%\payload\payload_main.cpp" /Fo"%BUILD_DIR%\payload_main.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> COM elevator%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /c "%SRC_DIR%\com\elevator.cpp" /Fo"%BUILD_DIR%\elevator.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> IPC client%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /c "%SRC_DIR%\payload\pipe_client.cpp" /Fo"%BUILD_DIR%\pipe_client.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> data extractor%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /I"%LIBS_DIR%\sqlite" /c "%SRC_DIR%\payload\data_extractor.cpp" /Fo"%BUILD_DIR%\data_extractor.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> AES-GCM%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /c "%SRC_DIR%\crypto\aes_gcm.cpp" /Fo"%BUILD_DIR%\aes_gcm.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> ChaCha20%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /c "%SRC_DIR%\crypto\chacha20.cpp" /Fo"%BUILD_DIR%\chacha20.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> handle duplicator%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /c "%SRC_DIR%\payload\handle_duplicator.cpp" /Fo"%BUILD_DIR%\handle_duplicator.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> syscall API%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /c "%SRC_DIR%\sys\internal_api.cpp" /Fo"%BUILD_DIR%\internal_api_payload.obj"
if errorlevel 1 exit /b 1

echo %C_DIM%  ^> syscall trampoline%C_RESET%
if "%VSCMD_ARG_TGT_ARCH%"=="arm64" (
    armasm64.exe -nologo "%SRC_DIR%\sys\syscall_trampoline_arm64.asm" -o "%BUILD_DIR%\syscall_trampoline_payload.obj"
) else (
    ml64.exe /nologo /c /Fo"%BUILD_DIR%\syscall_trampoline_payload.obj" "%SRC_DIR%\sys\syscall_trampoline_x64.asm"
)
if errorlevel 1 exit /b 1

echo %C_DIM%  ^> linking payload DLL%C_RESET%
link %LFLAGS_COMMON% %LFLAGS_MERGE% /DLL /OUT:"%BUILD_DIR%\%PAYLOAD_DLL_NAME%" ^
    "%BUILD_DIR%\payload_main.obj" "%BUILD_DIR%\bootstrap.obj" "%BUILD_DIR%\elevator.obj" ^
    "%BUILD_DIR%\pipe_client.obj" "%BUILD_DIR%\data_extractor.obj" "%BUILD_DIR%\aes_gcm.obj" ^
    "%BUILD_DIR%\chacha20.obj" "%BUILD_DIR%\handle_duplicator.obj" ^
    "%BUILD_DIR%\internal_api_payload.obj" "%BUILD_DIR%\syscall_trampoline_payload.obj" ^
    "%BUILD_DIR%\sqlite3.lib" ^
    bcrypt.lib ole32.lib oleaut32.lib shell32.lib version.lib comsuppw.lib crypt32.lib advapi32.lib kernel32.lib user32.lib libvcruntime.lib libucrt.lib
if errorlevel 1 exit /b 1
call :ok "Payload DLL ready"
goto :eof

:compile_encryptor
call :step "3/5" "Encryptor"
echo %C_DIM%  ^> compiling encryptor%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /Fe"%BUILD_DIR%\%ENCRYPTOR_EXE_NAME%" ^
    "%SRC_DIR%\tools\encryptor.cpp" "%BUILD_DIR%\chacha20.obj" ^
    /link %LFLAGS_COMMON% bcrypt.lib
if errorlevel 1 exit /b 1
call :ok "Encryptor ready"
goto :eof

:encrypt_payload
call :step "4/5" "Payload encryption"
echo %C_DIM%  ^> encrypting payload and embedding header%C_RESET%
"%BUILD_DIR%\%ENCRYPTOR_EXE_NAME%" "%BUILD_DIR%\%PAYLOAD_DLL_NAME%" "%BUILD_DIR%\chrome_decrypt.enc" "%BUILD_DIR%\%PAYLOAD_HEADER%"
if errorlevel 1 exit /b 1
call :ok "Payload encrypted and embedded header generated"
goto :eof

:compile_injector
call :step "5/5" "Injector"
echo %C_DIM%  ^> syscall trampoline%C_RESET%
if "%VSCMD_ARG_TGT_ARCH%"=="arm64" (
    armasm64.exe -nologo "%SRC_DIR%\sys\syscall_trampoline_arm64.asm" -o "%BUILD_DIR%\syscall_trampoline.obj"
) else (
    ml64.exe /nologo /c /Fo"%BUILD_DIR%\syscall_trampoline.obj" "%SRC_DIR%\sys\syscall_trampoline_x64.asm"
)
if errorlevel 1 exit /b 1

echo %C_DIM%  ^> CLI and orchestration%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /I"%BUILD_DIR%" /c "%SRC_DIR%\injector\injector_main.cpp" /Fo"%BUILD_DIR%\injector_main.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> browser discovery%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /I"%BUILD_DIR%" /c "%SRC_DIR%\injector\browser_discovery.cpp" /Fo"%BUILD_DIR%\browser_discovery.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> process terminator%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /I"%BUILD_DIR%" /c "%SRC_DIR%\injector\browser_terminator.cpp" /Fo"%BUILD_DIR%\browser_terminator.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> process manager%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /I"%BUILD_DIR%" /c "%SRC_DIR%\injector\process_manager.cpp" /Fo"%BUILD_DIR%\process_manager.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> IPC server%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /I"%BUILD_DIR%" /c "%SRC_DIR%\injector\pipe_server.cpp" /Fo"%BUILD_DIR%\pipe_server.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> injector%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /I"%BUILD_DIR%" /c "%SRC_DIR%\injector\injector.cpp" /Fo"%BUILD_DIR%\injector.obj"
if errorlevel 1 exit /b 1
echo %C_DIM%  ^> syscall API%C_RESET%
cl %CFLAGS_COMMON% %CFLAGS_CPP% /I"%BUILD_DIR%" /c "%SRC_DIR%\sys\internal_api.cpp" /Fo"%BUILD_DIR%\internal_api.obj"
if errorlevel 1 exit /b 1

echo %C_DIM%  ^> linking injector%C_RESET%
link %LFLAGS_COMMON% %LFLAGS_MERGE% /OUT:".\%FINAL_EXE_NAME%" ^
    "%BUILD_DIR%\injector_main.obj" "%BUILD_DIR%\browser_discovery.obj" ^
    "%BUILD_DIR%\browser_terminator.obj" "%BUILD_DIR%\process_manager.obj" ^
    "%BUILD_DIR%\pipe_server.obj" "%BUILD_DIR%\injector.obj" ^
    "%BUILD_DIR%\internal_api.obj" "%BUILD_DIR%\chacha20.obj" ^
    "%BUILD_DIR%\syscall_trampoline.obj" ^
    version.lib shell32.lib advapi32.lib user32.lib bcrypt.lib
if errorlevel 1 exit /b 1
call :ok "Injector ready"
goto :eof

:: =============================================================================
::  Result and helpers
:: =============================================================================

:success
call :cleanup
call :done
goto :eof

:cleanup
del /q "%BUILD_DIR%\*.obj" 2>nul
del /q "%BUILD_DIR%\*.lib" 2>nul
del /q "%BUILD_DIR%\*.exp" 2>nul
del /q "%BUILD_DIR%\%ENCRYPTOR_EXE_NAME%" 2>nul
del /q "%BUILD_DIR%\%PAYLOAD_HEADER%" 2>nul
del /q "*.obj" 2>nul
goto :eof

:done
echo.
echo %C_CYAN%  ------------------------------------------------%RESET%
echo %C_GREEN%  Build complete%RESET%
echo %C_CYAN%  ------------------------------------------------%RESET%
echo.
echo   Executable: %C_YELLOW%.\%FINAL_EXE_NAME%%RESET%
for %%A in (".\%FINAL_EXE_NAME%") do echo   Size:       %%~zA bytes
echo   Payload:    %BUILD_DIR%\%PAYLOAD_DLL_NAME%
echo.
echo %C_DIM%  Rebuild with: make.bat ^| Clean with: make.bat clean%RESET%
goto :eof

:fail
echo.
call :err "Build failed"
endlocal
exit /b 1

:banner
echo.
echo %C_CYAN%  ==================================================%RESET%
echo %C_CYAN%    Chrome Unlocker  v2.0.0  Build System%RESET%
echo %C_CYAN%    Chromium ABE extraction - x64 / ARM64%RESET%
echo %C_CYAN%  ==================================================%RESET%
echo.
goto :eof

:check_env
call :info "Verifying MSVC build environment"
if not defined VSCMD_ARG_TGT_ARCH (
    call :err "Run this script from a Developer Command Prompt for VS"
    exit /b 1
)
if /i "%VSCMD_ARG_TGT_ARCH%"=="x64" goto :env_ok
if /i "%VSCMD_ARG_TGT_ARCH%"=="arm64" goto :env_ok
call :err "Unsupported target architecture: %VSCMD_ARG_TGT_ARCH%"
exit /b 1
:env_ok
call :ok "Target architecture: %VSCMD_ARG_TGT_ARCH%"
echo.
goto :eof

:step
echo %C_YELLOW%  [%~1] %~2%RESET%
echo %C_DIM%  ------------------------------------------------%RESET%
goto :eof

:info
echo %C_CYAN%  [i] %~1%RESET%
goto :eof

:ok
echo %C_GREEN%  [ok] %~1%RESET%
goto :eof

:err
echo %C_RED%  [fail] %~1%RESET%
goto :eof
