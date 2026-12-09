@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

echo ============================================================
echo   Free AI Gateway - 本地一键打包 Windows 桌面软件版（无黑框 + 托盘）
echo ============================================================

python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
if errorlevel 1 (
    echo [错误] 本地打包 EXE 需要先安装 Python 3.9+（官网: https://www.python.org/）。
    echo [提示] 也可以直接将本仓库推送到 GitHub，由 GitHub Actions 自动云端打包。
    pause
    exit /b 1
)

for /f "delims=" %%V in ('python -c "import gateway; print(gateway.APP_VERSION)"') do set "APP_VER=%%V"
if not defined APP_VER exit /b 1

echo [1/3] 准备干净隔离构建环境 (.build_venv) 并检查锁定构建依赖...
set "VENV_DIR=%~dp0.build_venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"
if not exist "%VENV_PY%" (
    echo [提示] 正在创建独立构建虚拟环境 .build_venv（避免带入全局多余第三方包）...
    python -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [错误] 创建构建虚拟环境失败。
        pause
        exit /b 1
    )
)
"%VENV_PY%" -c "import PyInstaller, webview, pythonnet" >nul 2>nul
if errorlevel 1 (
    echo [提示] 正在向隔离环境安装锁定构建依赖 (requirements-build.txt)...
    "%VENV_PY%" -m pip install -r requirements-build.txt
    if errorlevel 1 (
        echo [错误] 安装构建依赖失败，请检查网络或代理后重试。
        pause
        exit /b 1
    )
)

echo [2/3] 正在打包 Windows 桌面目录版 FreeAIGateway-v%APP_VER%（无黑框 + 内嵌窗口 + 系统托盘）...
"%VENV_PY%" -m PyInstaller --noconfirm --clean --onedir --noupx --windowed ^
    --icon "app.ico" ^
    --add-data "admin_ui.html;." ^
    --add-data "app.ico;." ^
    --hidden-import "clr" ^
    --hidden-import "pythonnet" ^
    --collect-all "webview" ^
    --collect-all "pythonnet" ^
    --exclude-module "setuptools" ^
    --exclude-module "pkg_resources" ^
    --exclude-module "cryptography" ^
    --exclude-module "markupsafe" ^
    --exclude-module "jinja2" ^
    --name "FreeAIGateway-v%APP_VER%" ^
    desktop_app.py

if errorlevel 1 (
    echo [错误] 打包失败，请查看上方报错信息。
    pause
    exit /b 1
)

if exist "%~dp0build" rmdir /s /q "%~dp0build"
if exist "%~dp0FreeAIGateway-v%APP_VER%.spec" del /f /q "%~dp0FreeAIGateway-v%APP_VER%.spec"

echo [3/3] 打包完成！
echo 输出目录: %~dp0dist\FreeAIGateway-v%APP_VER%\
echo 启动程序: %~dp0dist\FreeAIGateway-v%APP_VER%\FreeAIGateway-v%APP_VER%.exe
if exist "%~dp0dist\FreeAIGateway-v%APP_VER%\config.json" (
    echo [安全警告] 检测到输出目录中存在个人 config.json！分发给他人前请务必移除，避免泄露 API Key。
)
if exist "%~dp0dist\FreeAIGateway-v%APP_VER%\usage_stats.json" (
    echo [安全警告] 检测到输出目录中存在个人 usage_stats.json！分发前请移除。
)
if exist "%~dp0dist\FreeAIGateway-v%APP_VER%\gateway_logs.jsonl" (
    echo [安全警告] 检测到输出目录中存在本地运行日志 gateway_logs.jsonl！分发前请移除。
)
echo.
echo 提示：分发时请优先使用 scripts\package_release.py 生成不含个人配置的干净发布压缩包，
echo       手动拷贝时务必保留 _internal 目录，且严禁连带复制 config.json、usage_stats.json 或 gateway_logs.jsonl。
pause
exit /b 0
