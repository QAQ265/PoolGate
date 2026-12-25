@echo off
setlocal EnableExtensions
rem ===========================================================
rem  Starts the three local services used by PoolGate:
rem    Trae2API-Hub  :8791  (own console window)
rem    CreditCheckin :8765  (minimised window, daily check-in web API)
rem    PoolGate      :8790  (own console window)
rem  Console: http://127.0.0.1:8790/
rem  ASCII-only on purpose: cmd.exe reads .cmd files with the console code page.
rem ===========================================================

cd /d "%~dp0"
set "APIKEY_ROOT=%~dp0.."
set "CHECKIN_EXE=%~dp0..\..\credit\credit-checkin\dist\CreditCheckin.exe"

rem Do not write .pyc bytecode caches: AV engines flag the compiled form of
rem some upstream modules (embedded RSA key + custom base64 alphabet) as
rem Backdoor/Meterpreter, and Python regenerates the file on every run.
set "PYTHONDONTWRITEBYTECODE=1"

echo [1/3] Trae2API-Hub :8791
start "Trae2API-Hub" cmd /k call "%APIKEY_ROOT%\trae2api-hub-main\start-trae2api-hub.bat"

echo [2/3] CreditCheckin :8765
if exist "%CHECKIN_EXE%" (
  start "CreditCheckin" /min "%CHECKIN_EXE%" web --port 8765 --no-browser
) else (
  echo [WARN] CreditCheckin.exe not found: %CHECKIN_EXE%
)

echo [3/3] PoolGate :8790
start "PoolGate" cmd /k python -B -u -m poolgate

echo.
echo Started. Open http://127.0.0.1:8790/ once all three are up.
endlocal
