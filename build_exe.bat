@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

echo ============================================================
echo   Free AI Gateway - 本地一键打包 Windows 目录版（不自解压）
echo ============================================================

python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
if errorlevel 1 (
    echo [错误] 本地打包 EXE 需要先安装 Python 3.9+（官网: https://www.python.org/）。
    echo [提示] 也可以直接将本仓库推送到 GitHub，由 GitHub Actions 自动云端打包 EXE。
    pause
    exit /b 1
)

for /f "delims=" %%V in ('python -c "import gateway; print(gateway.APP_VERSION)"') do set "APP_VER=%%V"
if not defined APP_VER exit /b 1

echo [1/3] 检查 PyInstaller...
python -m PyInstaller --version >nul 2>nul
if errorlevel 1 (
    echo [提示] 未检测到 PyInstaller，正在通过官方 pip 安装...
    python -m pip install -r requirements-build.txt
    if errorlevel 1 (
        echo [错误] 安装 PyInstaller 失败，请检查网络或代理后重试。
        pause
        exit /b 1
    )
)

echo [2/3] 正在打包目录版 FreeAIGateway-v%APP_VER%.exe（自动内嵌 admin_ui.html 与 app.ico 图标）...
python -m PyInstaller --noconfirm --clean --onedir --noupx --console ^
    --icon "app.ico" ^
    --add-data "admin_ui.html;." ^
    --name "FreeAIGateway-v%APP_VER%" ^
    gateway.py

if errorlevel 1 (
    echo [错误] 打包失败，请查看上方报错信息。
    pause
    exit /b 1
)

echo [3/3] 打包完成！
echo 输出文件: %~dp0dist\FreeAIGateway-v%APP_VER%\FreeAIGateway-v%APP_VER%.exe
echo.
echo 提示：将 dist\FreeAIGateway-v%APP_VER%\FreeAIGateway-v%APP_VER%.exe 所在的整个文件夹拷到 Windows 电脑，保留 _internal 后双击运行，
echo       配置文件 config.json 会自动保存在 .exe 同级目录，重启不丢失。
pause
exit /b 0
