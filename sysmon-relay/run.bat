@echo off
rem SysMon agent relay - uruchamia agenta w Dockerze jednym poleceniem (Windows, Docker Desktop).
rem
rem   run.bat            pierwsza konfiguracja (pyta o ustawienia, zapisuje .env) i start
rem   run.bat stop       zatrzymaj agenta
rem   run.bat logs       logi na zywo
rem   run.bat status     stan kontenera i agenta
rem
rem Wymaga: Docker Desktop uruchomiony (ikona wieloryba w zasobniku).
rem Uwaga: Docker Desktop dziala w maszynie wirtualnej - agent widzi siec tej maszyny, nie Twoja LAN.

setlocal EnableExtensions
cd /d "%~dp0"

set "CMD=%~1"
if "%CMD%"=="" set "CMD=start"
set "COMPOSE=docker compose -f docker-compose.yml -f docker-compose.desktop.yml"

where docker >nul 2>&1
if errorlevel 1 (
    echo Nie znaleziono polecenia docker. Zainstaluj Docker Desktop i uruchom go.
    exit /b 1
)
docker compose version >nul 2>&1
if errorlevel 1 (
    echo Brak pluginu "docker compose". Zaktualizuj Docker Desktop.
    exit /b 1
)

if /i "%CMD%"=="stop" (
    %COMPOSE% down
    exit /b %errorlevel%
)
if /i "%CMD%"=="logs" (
    %COMPOSE% logs -f --tail 100
    exit /b %errorlevel%
)
if /i "%CMD%"=="status" (
    %COMPOSE% ps
    call :port
    curl.exe -sk "https://localhost:%PORT%/v1/relay/status"
    echo.
    exit /b 0
)
if /i not "%CMD%"=="start" (
    echo Uzycie: run.bat [start^|stop^|logs^|status]
    exit /b 2
)

rem ---- start ----
if not exist .env call :first_setup
if errorlevel 1 exit /b 1

if not exist config mkdir config
if not exist data mkdir data

%COMPOSE% up -d --build
if errorlevel 1 (
    echo Nie udalo sie uruchomic agenta. Sprawdz, czy Docker Desktop dziala.
    exit /b 1
)
call :port
echo.
echo Agent dziala. Stan: https://localhost:%PORT%/v1/relay/status  ^(certyfikat samopodpisany^)
echo Logi: run.bat logs     Stan: run.bat status     Stop: run.bat stop
exit /b 0

rem ---- pierwsza konfiguracja: zapisuje .env ----
:first_setup
echo Pierwsza konfiguracja agenta ^(wartosci zapisze plik .env^).
echo Sekret SYSMON_RELAY_SECRET to ten sam, co w pliku .env projektu SysMon ^(portal^).
echo.
set "AGENT_ID="
set /p "AGENT_ID=ID agenta (unikalne w lancuchu, np. siec-biuro): "
if "%AGENT_ID%"=="" (
    echo ID agenta jest wymagane.
    exit /b 1
)
set "SECRET="
set /p "SECRET=Wspolny sekret SYSMON_RELAY_SECRET: "
if "%SECRET%"=="" (
    echo Sekret jest wymagany.
    exit /b 1
)
set "UPSTREAM="
set /p "UPSTREAM=Nastepny hop (np. https://sysmon.firma.pl/api.php): "
set "INSECURE=0"
set /p "INSECURE=Nie sprawdzac certyfikatu nastepnego hopa? (0/1) [0]: "
if "%INSECURE%"=="" set "INSECURE=0"
set "PORT=8443"
set /p "PORT=Port nasluchu agenta na tym hoscie [8443]: "
if "%PORT%"=="" set "PORT=8443"
set "INTERVAL=900"
set /p "INTERVAL=Co ile sekund wykrywac siec [900]: "
if "%INTERVAL%"=="" set "INTERVAL=900"

(
    echo SYSMON_AGENT_ID=%AGENT_ID%
    echo SYSMON_RELAY_SECRET=%SECRET%
    echo SYSMON_UPSTREAM_URL=%UPSTREAM%
    echo SYSMON_INSECURE_TLS=%INSECURE%
    echo RELAY_PORT=%PORT%
    echo SCAN_INTERVAL_SECONDS=%INTERVAL%
) > .env
echo Zapisano .env.
exit /b 0

rem ---- odczyt RELAY_PORT z .env (domyslnie 8443) ----
:port
set "PORT=8443"
for /f "tokens=2 delims==" %%p in ('findstr /b "RELAY_PORT=" .env 2^>nul') do set "PORT=%%p"
exit /b 0
