@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

set "PORTABLE_DIR=%~dp0runtime\python"
set "PORTABLE_PY=%PORTABLE_DIR%\python.exe"
set "PY_VER=3.14.10"
set "ZIP_NAME=python-%PY_VER%-embed-amd64.zip"
set "EXPECTED_SHA256=90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159"
set "DOWNLOAD_URL=https://www.python.org/ftp/python/%PY_VER%/%ZIP_NAME%"
set "TMP_ZIP=%~dp0runtime\%ZIP_NAME%"

echo ====================================================================
echo   离线绿色免安装运行包准备工具 (官方 Python %PY_VER% Embeddable)
echo ====================================================================
echo 本工具会从 Python 官网 (%DOWNLOAD_URL%) 下载约 11MB 的官方绿色包
echo 并解压到当前目录的 runtime\python\ 下，方便您直接拷贝到没装 Python
echo 的其他 Windows 电脑上离线双击 run.bat 即可运行！
echo.

if not exist "%~dp0runtime" mkdir "%~dp0runtime"
if exist "%TMP_ZIP%" del /f /q "%TMP_ZIP%"

echo [1/3] 正在从官方 python.org 下载绿色嵌入式 Python...
where curl.exe >nul 2>nul
if not errorlevel 1 (
    curl.exe -fL --retry 2 --connect-timeout 20 -o "%TMP_ZIP%" "%DOWNLOAD_URL%"
)
if not exist "%TMP_ZIP%" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri $env:DOWNLOAD_URL -OutFile $env:TMP_ZIP"
)

if not exist "%TMP_ZIP%" (
    echo [错误] 下载失败，请检查网络连接或代理后重试。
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

echo [2/3] 正在解压到 runtime\python\ ...
if exist "%PORTABLE_DIR%" rmdir /s /q "%PORTABLE_DIR%"
mkdir "%PORTABLE_DIR%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive -LiteralPath $env:TMP_ZIP -DestinationPath $env:PORTABLE_DIR -Force"
del /f /q "%TMP_ZIP%" >nul 2>nul

echo [3/3] 校验绿色运行环境...
"%PORTABLE_PY%" -c "import os, sys, http.server, urllib.request, ssl, json; sys.path.insert(0, os.getcwd()); import gateway, desktop_app; print('OK -> Python', sys.version.split()[0], 'Gateway', gateway.APP_VERSION)"
if errorlevel 1 (
    echo [错误] 绿色 Python 校验失败。
    pause
    exit /b 1
)

echo.
echo ====================================================================
echo   准备完成！
echo   现在可以将本文件夹拷贝到任意未安装 Python 的 64 位 Windows 电脑，
echo   直接双击 run.bat 即可免安装启动！
echo   （分享给别人前请记得不要把包含自己密钥的 config.json 拷出去）
echo ====================================================================
pause
exit /b 0
