@echo off
setlocal
pushd "%~dp0" || exit /b 1
chcp 65001 >nul
if not exist "Input\" mkdir "Input"
if not exist "sorry-decryptor.exe" (
    echo Extract the Windows release first, or run build.cmd in the source folder.
    popd
    if not defined SORRY_NO_PAUSE pause
    exit /b 1
)
if not exist "Input\*.sorry" (
    echo Put .sorry copies in the Input folder and start again.
    echo Optional: .DMP copies, session.pem, file.key or matching .sorry.key files.
    echo For a trusted original, add a matching .sorry.original file.
    if not defined SORRY_NO_PAUSE start "" explorer.exe "%CD%\Input"
    popd
    if not defined SORRY_NO_PAUSE pause
    exit /b 1
)
".\sorry-decryptor.exe" recover ".\Input"
set "result=%errorlevel%"
popd
if not defined SORRY_NO_PAUSE pause
exit /b %result%
