@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "GOWORK=off"
set "GOTOOLCHAIN=local"
set "GOPROXY=off"
go run build.go %*
set "result=%errorlevel%"
popd
if not defined SORRY_NO_PAUSE pause
exit /b %result%
