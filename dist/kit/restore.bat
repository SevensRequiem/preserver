@echo off
rem Restores one preserver backup on Windows without preserver installed. Uses the kit's
rem preserver.exe (the release build, else this host's build), copied into a private run
rem directory and checked against the kit's SHA256SUMS there; without one, the kit's age.exe
rem decrypts the file, which then needs git (a .bundle) or tar with zstd (a .tar.zst).
rem Run it as: kit\scripts\restore.bat FILE DEST
rem
rem Before anything else it copies the kit's SHA256SUMS and itself into the run directory, checks
rem its copy against that SHA256SUMS copy and goes on in the copy. cmd reads a batch file while
rem it runs it, going back to the file at a saved offset after every command, so a script run
rem from the drive would run whatever someone who can write the drive put past the current line
rem while preserver or age waits for the password. The copy is called on one line that ends the
rem drive file's run with exit /b, so cmd never reads another line of the drive's file, and every
rem later check reads the SHA256SUMS copy, so the kit counts as it was when the person started the
rem script.
rem
rem No path goes on a call line as text: call parses its line a second time, doubling every caret
rem (quoted ones too) and expanding percent signs again, so C:\a^b or C:\100%x\ would arrive
rem changed. Paths travel in variables that the called code reads, and the copy's own path is
rem written %%PRESERVER_KIT_RUN%%, expanded only in call's second pass, after the doubling. For the
rem same reason a for /f command names RUN as %%RUN%%: its cmd /c expands percent signs again.
rem The kit names a call line does carry can only fail their SHA256SUMS lookup when call changes
rem them. A for body is scanned for loop variables after percent signs were expanded into it, so
rem a %n in a path there would become the loop value: paths stand only in the in () set of a for
rem that is not inside another for's body, and a body sets the loop value alone.
setlocal EnableExtensions DisableDelayedExpansion
if defined PRESERVER_KIT_RUN if /i "%~dp0"=="%PRESERVER_KIT_RUN%\" goto copied
if "%~2"=="" (
  echo usage: restore.bat FILE DEST
  echo   FILE is a .bundle.age or .tar.zst.age on the drive; identity.age is found above it
  exit /b 2
)
for %%k in ("%~dp0..") do set "KIT=%%~fk"
if not defined LOCALAPPDATA (
  echo LOCALAPPDATA is not set
  exit /b 1
)
if not exist "%LOCALAPPDATA%\preserver" mkdir "%LOCALAPPDATA%\preserver" || exit /b 1
:mkrun
set "RUN=%LOCALAPPDATA%\preserver\kit-run.%RANDOM%%RANDOM%"
if exist "%RUN%" goto mkrun
mkdir "%RUN%" || exit /b 1
if not exist "%KIT%\SHA256SUMS" (
  echo "%KIT%\SHA256SUMS" is missing: the kit is incomplete
  rd /s /q "%RUN%" 2>nul
  exit /b 1
)
copy /y /b "%KIT%\SHA256SUMS" "%RUN%\SHA256SUMS" >nul || (
  rd /s /q "%RUN%" 2>nul
  exit /b 1
)
call :fetch "scripts/restore.bat" restore.bat || (
  rd /s /q "%RUN%" 2>nul
  exit /b 1
)
set "PRESERVER_KIT=%KIT%"
set "PRESERVER_KIT_RUN=%RUN%"
set "PRESERVER_KIT_FILE=%~f1"
set "PRESERVER_KIT_DEST=%~f2"
rem One line, parsed whole before it runs: whatever the copy does, even when it cannot start, the
rem drive file's run ends here without cmd reading another line of it. The copy removes RUN when
rem it ends; RUN still there means it never got that far. exit /b alone keeps the copy's
rem errorlevel.
call "%%PRESERVER_KIT_RUN%%\restore.bat" & if exist "%RUN%\restore.bat" (echo the checked copy "%RUN%\restore.bat" did not start or did not finish; nothing more runs from the drive & rd /s /q "%RUN%" 2>nul & exit /b 1) else exit /b

:copied
set "KIT=%PRESERVER_KIT%"
set "RUN=%PRESERVER_KIT_RUN%"
set "FILE=%PRESERVER_KIT_FILE%"
set "DEST=%PRESERVER_KIT_DEST%"
set "PRESERVER_KIT="
set "PRESERVER_KIT_RUN="
set "PRESERVER_KIT_FILE="
set "PRESERVER_KIT_DEST="
rem A DEST ending in a backslash (D:\ or .\out\) would reach preserver.exe as a path ending in a
rem quote, since the C runtime reads \" as a literal one: the backslash goes, or a drive root
rem gets a dot after it.
if "%DEST:~-1%"=="\" (
  if "%DEST:~-2,1%"==":" (set "DEST=%DEST%.") else set "DEST=%DEST:~0,-1%"
)
if not exist "%FILE%" (
  echo "%FILE%": no such file
  set "RC=1"
  goto cleanup
)

set "BIN="
call :try "preserver/release/preserver-x86_64-pc-windows-msvc.exe"
rem The arch is spelled out: preserver-*-pc-windows-* also matches preserver-gui-*, a window
rem that ignores its arguments. Windows on ARM runs x86_64 builds too.
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" call :hosts aarch64
call :hosts x86_64
if defined BIN (
  echo using the kit's %BIN%
  "%RUN%\preserver.exe" restore -- "%FILE%" "%DEST%"
  goto done
)

echo no preserver in the kit runs here; falling back to age
set "AGE="
for %%z in ("%KIT%\age\age-v*-windows-amd64.zip") do set "AGE=%%~nxz"
if not defined AGE (
  echo the kit has no age for Windows
  set "RC=1"
  goto cleanup
)
call :fetch "age/%AGE%" age.zip || (
  set "RC=1"
  goto cleanup
)
set "PS_ZIP=%RUN%\age.zip"
set "PS_OUT=%RUN%"
powershell -NoProfile -NonInteractive -Command "Expand-Archive -LiteralPath $env:PS_ZIP -DestinationPath $env:PS_OUT -Force" || (
  set "RC=1"
  goto cleanup
)
set "ID="
for %%d in ("%FILE%\..") do set "D=%%~fd"
call :findid
if not defined ID (
  echo no identity.age found above "%FILE%"
  set "RC=1"
  goto cleanup
)
if not exist "%DEST%" mkdir "%DEST%" || (
  set "RC=1"
  goto cleanup
)
for %%n in ("%FILE%") do set "BASE=%%~nn"
set "OUT=%DEST%\%BASE%"
echo age asks for the restore password of "%ID%"
"%RUN%\age\age.exe" -d -i "%ID%" -o "%OUT%" -- "%FILE%" || (
  set "RC=1"
  goto cleanup
)
echo decrypted to "%OUT%"
echo   a .bundle: git clone "%OUT%" DIR
echo   a .tar.zst: tar -xf "%OUT%" -C DIR  (needs a tar with zstd; a Dnn goes over its month's L0)

:done
set "RC=%ERRORLEVEL%"
:cleanup
rem One line: this file is in RUN, and cmd would read a next line from the file rd just removed.
rd /s /q "%RUN%" 2>nul & exit /b %RC%

rem try REL: copies kit\REL into the run dir as preserver.exe, checks it, and runs --version.
:try
set "R=%~1"
if not exist "%KIT%\%R:/=\%" exit /b 1
call :fetch "%~1" preserver.exe || exit /b 1
"%RUN%\preserver.exe" --version >nul 2>&1 || (
  echo %~1: cannot run here, trying the next
  del /q "%RUN%\preserver.exe"
  exit /b 1
)
set "BIN=%~1"
exit /b 0

rem hosts ARCH: tries the kit's host builds for ARCH. A subroutine, so that KIT stands in the
rem in () set of a for that is not inside another for's body.
:hosts
for %%h in ("%KIT%\preserver\host\preserver-%~1-pc-windows-*.exe") do if not defined BIN call :try "preserver/host/%%~nxh"
exit /b 0

rem fetch REL NAME: copies kit\REL to RUN\NAME and checks the copy against the run dir's copy of
rem the kit's SHA256SUMS, taken when the script started.
:fetch
set "WANT="
set "GOT="
set "R=%~1"
for /f "tokens=1,2" %%a in ('findstr /l /c:"  %~1" "%%RUN%%\SHA256SUMS"') do if "%%b"=="%~1" if not defined WANT set "WANT=%%a"
if not defined WANT (
  echo %~1: not listed in the kit's SHA256SUMS
  exit /b 1
)
copy /y /b "%KIT%\%R:/=\%" "%RUN%\%~2" >nul || exit /b 1
for /f "skip=1 delims=" %%h in ('certutil -hashfile "%%RUN%%\%~2" SHA256') do if not defined GOT set "GOT=%%h"
set "GOT=%GOT: =%"
if /i not "%GOT%"=="%WANT%" (
  echo %~1: does not match the kit's SHA256SUMS, refused ^(damaged or altered drive^)
  del /q "%RUN%\%~2"
  exit /b 1
)
exit /b 0

rem findid: the identity.age stored with a backup, up to four levels above the folder D.
:findid
for /l %%i in (1,1,4) do call :findid1
exit /b 0
:findid1
if defined ID exit /b 0
if exist "%D%\identity.age" set "ID=%D%\identity.age"
if not defined ID if exist "%D%\github-repos-personal\identity.age" set "ID=%D%\github-repos-personal\identity.age"
for %%p in ("%D%\..") do set "D=%%~fp"
exit /b 0
