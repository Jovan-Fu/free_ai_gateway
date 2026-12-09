@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

set "PORTABLE_DIR=%~dp0runtime\python"
set "PORTABLE_PY=%PORTABLE_DIR%\python.exe"
set "PORTABLE_PYW=%PORTABLE_DIR%\pythonw.exe"
set "PY_VER=3.14.11"
set "EXPECTED_SHA256=52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"

REM 如传了 --console / --headless / --no-browser，保持命令行黑框模式运行
set "CONSOLE_MODE=0"
for %%A in (%*) do (
    if /I "%%~A"=="--console" set "CONSOLE_MODE=1"
    if /I "%%~A"=="--headless" set "CONSOLE_MODE=1"
    if /I "%%~A"=="--no-browser" set "CONSOLE_MODE=1"
)

REM 1. 优先使用本目录自带的绿色免安装 Python
if exist "%PORTABLE_PY%" (
    "%PORTABLE_PY%" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
    if not errorlevel 1 (
        if "%CONSOLE_MODE%"=="1" (
            "%PORTABLE_PY%" gateway.py %*
            goto :END_CONSOLE
        )
        if exist "%PORTABLE_PYW%" (
            start "" "%PORTABLE_PYW%" desktop_app.py %*
            exit /b 0
        )
        start "" "%PORTABLE_PY%" desktop_app.py %*
        exit /b 0
    )
)

REM 2. 检测系统是否已安装真正的 Python 3.9+（自动排除 Windows 应用商店空壳）
python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
if not errorlevel 1 (
    if "%CONSOLE_MODE%"=="1" (
        python gateway.py %*
        goto :END_CONSOLE
    )
    for /f "delims=" %%P in ('python -c "import os,sys; w=os.path.join(os.path.dirname(sys.executable),'pythonw.exe'); print(w if os.path.isfile(w) else sys.executable)"') do set "SYS_PYW=%%P"
    start "" "%SYS_PYW%" desktop_app.py %*
    exit /b 0
)

py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
if not errorlevel 1 (
    if "%CONSOLE_MODE%"=="1" (
        py -3 gateway.py %*
        goto :END_CONSOLE
    )
    for /f "delims=" %%P in ('py -3 -c "import os,sys; w=os.path.join(os.path.dirname(sys.executable),'pythonw.exe'); print(w if os.path.isfile(w) else sys.executable)"') do set "SYS_PYW=%%P"
    start "" "%SYS_PYW%" desktop_app.py %*
    exit /b 0
)

REM 3. 本机未安装 Python：自动从 Python 官方网站拉取绿色嵌入式运行包（免安装、不写注册表）
echo ============================================================
echo   Free AI Gateway - 本地免费 AI 轮询网关（免安装绿色版）
echo ============================================================
echo [提示] 当前电脑未安装 Python，无需手动安装！
echo [提示] 正在自动从 Python 官方网站 (https://www.python.org/) 拉取免安装绿色运行包（约 11MB）...

set "ARCH_TAG=amd64"
if /I "%PROCESSOR_ARCHITECTURE%"=="x86" (
    if not defined PROCESSOR_ARCHITEW6432 set "ARCH_TAG=win32"
)
if /I not "%ARCH_TAG%"=="amd64" (
    echo [错误] 当前为 32 位 Windows，出于 SHA-256 完整性安全策略，请从官网手动安装 Python 3.9+：https://www.python.org/
    pause
    exit /b 1
)
set "ZIP_NAME=python-%PY_VER%-embed-%ARCH_TAG%.zip"
set "DOWNLOAD_URL=https://www.python.org/ftp/python/%PY_VER%/%ZIP_NAME%"
set "TMP_ZIP=%~dp0runtime\%ZIP_NAME%"

if not exist "%~dp0runtime" mkdir "%~dp0runtime"
if exist "%TMP_ZIP%" del /f /q "%TMP_ZIP%"

echo [下载] %DOWNLOAD_URL%
where curl.exe >nul 2>nul
if not errorlevel 1 (
    curl.exe -fL --retry 2 --connect-timeout 20 -o "%TMP_ZIP%" "%DOWNLOAD_URL%"
)

if not exist "%TMP_ZIP%" (
    echo [下载] 尝试使用 PowerShell 下载...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri $env:DOWNLOAD_URL -OutFile $env:TMP_ZIP"
)

if not exist "%TMP_ZIP%" (
    echo.
    echo [错误] 自动下载官方绿色 Python 失败，请检查网络连接或系统代理后重试。
    echo [备选] 您也可以直接从官方网址手动下载安装 Python: https://www.python.org/
    pause
    exit /b 1
)

echo [校验] 正在核对官方 SHA-256 完整性校验和...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$h = (Get-FileHash -LiteralPath $env:TMP_ZIP -Algorithm SHA256).Hash.ToLowerInvariant(); if ($h -ne $env:EXPECTED_SHA256.ToLowerInvariant()) { Write-Error ('SHA-256 mismatch: ' + $h); exit 1 }"
if errorlevel 1 (
    del /f /q "%TMP_ZIP%" >nul 2>nul
    echo [错误] 下载文件 SHA-256 校验失败，已拒绝解压并删除文件！请检查网络或代理安全。
    pause
    exit /b 1
)

echo [解压] 正在解压到 runtime\python\（纯绿色免安装，不改动系统）...
if exist "%PORTABLE_DIR%" rmdir /s /q "%PORTABLE_DIR%"
mkdir "%PORTABLE_DIR%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive -LiteralPath $env:TMP_ZIP -DestinationPath $env:PORTABLE_DIR -Force"
del /f /q "%TMP_ZIP%" >nul 2>nul

if not exist "%PORTABLE_PY%" (
    echo [错误] 解压官方绿色运行包失败，请重试。
    pause
    exit /b 1
)

echo [校验] 绿色 Python 环境就绪！正在启动桌面版网关...
if exist "%PORTABLE_PYW%" (
    start "" "%PORTABLE_PYW%" desktop_app.py %*
    exit /b 0
)
start "" "%PORTABLE_PY%" desktop_app.py %*
exit /b 0

:END_CONSOLE
echo.
pause
exit /b 0
