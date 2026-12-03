@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

set "PORTABLE_DIR=%~dp0runtime\python"
set "PORTABLE_PY=%PORTABLE_DIR%\python.exe"
set "PY_VER=3.12.10"
set "ZIP_NAME=python-%PY_VER%-embed-amd64.zip"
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
    powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri '%DOWNLOAD_URL%' -OutFile '%TMP_ZIP%'"
)

if not exist "%TMP_ZIP%" (
    echo [错误] 下载失败，请检查网络连接或代理后重试。
    pause
    exit /b 1
)

echo [2/3] 正在解压到 runtime\python\ ...
if exist "%PORTABLE_DIR%" rmdir /s /q "%PORTABLE_DIR%"
mkdir "%PORTABLE_DIR%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive -LiteralPath '%TMP_ZIP%' -DestinationPath '%PORTABLE_DIR%' -Force"
del /f /q "%TMP_ZIP%" >nul 2>nul

echo [3/3] 校验绿色运行环境...
"%PORTABLE_PY%" -c "import sys, http.server, urllib.request, ssl, json; print('OK -> Python', sys.version.split()[0])"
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
