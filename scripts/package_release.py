"""Publish complete directory bundles and allowlisted source files without user configuration."""
import argparse
import hashlib
import pathlib
import subprocess
import zipfile

DOCUMENTS=('README.md','LICENSE','config.example.json','RELEASE_NOTES.md')
SOURCE_ALLOWLIST_FILES=(
    '.gitattributes','.gitignore','LICENSE','README.md','RELEASE_NOTES.md',
    'admin_ui.html','app.ico','build_exe.bat','config.example.json',
    'desktop_app.py','gateway.py','prepare_portable.bat','requirements-build.txt','run.bat',
)
SOURCE_ALLOWLIST_GLOBS=('scripts/*.py','tests/*.py','.github/workflows/*.yml')
PRIVATE_NAMES={'config.json','usage_stats.json','gateway_logs.jsonl','.env'}
PRIVATE_SUFFIXES=('.pem','.key','.p12','.pfx')


def private_path(path):
    posix_low=path.as_posix().lower()
    if posix_low.endswith('certifi/cacert.pem'):
        return False
    name_low=path.name.lower()
    return (
        name_low in PRIVATE_NAMES
        or name_low.startswith(('config.json.','usage_stats.json.','gateway_logs.jsonl.','free_ai_gateway_logs_','.env.'))
        or 'with_keys' in name_low
        or path.suffix.lower() in PRIVATE_SUFFIXES
        or any(part in ('.git','.security-backups','__pycache__','.build_venv','.venv') for part in path.parts)
    )


def _require(condition, message):
    if not condition:
        raise AssertionError(message)


def package_windows(root,version):
    name=f'FreeAIGateway-v{version}'
    # Prefer version-free FreeAIGateway.exe (keeps shortcuts & auto-update seamless across versions), with legacy fallback
    bundle=root/'dist'/'FreeAIGateway'
    binary=bundle/'FreeAIGateway.exe'
    if not (binary.is_file() and (bundle/'_internal').is_dir()):
        bundle=root/'dist'/name
        binary=bundle/(name+'.exe')
    _require(binary.is_file() and (bundle/'_internal').is_dir(), 'Build a complete --onedir bundle first')
    files=[binary]+[p for p in sorted((bundle/'_internal').rglob('*')) if p.is_file()]
    _require(all(not private_path(p.relative_to(bundle)) for p in files), 'Unexpected private file in dependencies')
    output=root/'dist'/f'{name}-Windows.zip'
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path,arcname=f'{name}/{path.relative_to(bundle).as_posix()}')
        for document in DOCUMENTS:
            archive.write(root/document,arcname=f'{name}/{document}')
    return output


def _write_exec_entry(archive, arcname, data, mode=0o755):
    info=zipfile.ZipInfo(arcname)
    info.compress_type=zipfile.ZIP_DEFLATED
    info.create_system=3  # Unix permissions preserved on macOS/Linux extractors
    info.external_attr=(0o100000 | mode) << 16
    archive.writestr(info, data)


def package_macos(root,version,platform_label='macOS'):
    name=f'FreeAIGateway-v{version}'
    folder=f'{name}-{platform_label}'
    # Prefer clean extension-free 'FreeAIGateway' so macOS Finder never misreads '.1' as a document suffix
    binary=root/'dist'/'FreeAIGateway'
    if not binary.is_file():
        binary=root/'dist'/name
    _require(binary.is_file(), 'Build macOS binary first')
    output=root/'dist'/f'{folder}.zip'
    launcher=(
        '#!/bin/bash\n'
        'cd "$(dirname "$0")" || exit 1\n'
        'xattr -d com.apple.quarantine "./FreeAIGateway" 2>/dev/null || true\n'
        'chmod +x "./FreeAIGateway" 2>/dev/null || true\n'
        'exec "./FreeAIGateway" "$@"\n'
    ).encode('utf-8')
    arch_hint='Intel (x86_64) Mac' if 'intel' in platform_label.lower() else ('Apple Silicon (M1/M2/M3/M4) Mac' if 'arm64' in platform_label.lower() else 'macOS')
    guide=(
        f'Free AI Gateway v{version} ({arch_hint})\n\n'
        '启动方式：\n'
        '1. 双击文件夹里的「点我启动.command」（或右键 -> 打开方式 -> 终端）。\n'
        '2. 若首次提示“无法验证开发者”，请右键点击「点我启动.command」-> 点「打开」，或在「系统设置 -> 隐私与安全性」点「仍要打开」。\n'
        '3. 保持终端窗口开启即可在后台提供服务，浏览器会自动弹出管理页面。\n'
        '4. 若仍被权限拦截，可在终端输入：cd 拖入本文件夹 && chmod +x 点我启动.command FreeAIGateway && ./FreeAIGateway\n'
    ).encode('utf-8')
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        _write_exec_entry(archive, f'{folder}/FreeAIGateway', binary.read_bytes(), mode=0o755)
        _write_exec_entry(archive, f'{folder}/点我启动.command', launcher, mode=0o755)
        archive.writestr(f'{folder}/macOS运行说明.txt', guide)
        for document in DOCUMENTS:
            archive.write(root/document, arcname=f'{folder}/{document}')
    return output


def _collect_source_files(root):
    try:
        raw=subprocess.check_output(['git','-C',str(root),'ls-files','-z'],stderr=subprocess.DEVNULL)
        return [name for name in raw.decode('utf-8').split('\0') if name]
    except (FileNotFoundError,subprocess.CalledProcessError):
        found=[]
        for rel in SOURCE_ALLOWLIST_FILES:
            if (root/rel).is_file():
                found.append(rel)
        for pattern in SOURCE_ALLOWLIST_GLOBS:
            for p in sorted(root.glob(pattern)):
                if p.is_file():
                    found.append(p.relative_to(root).as_posix())
        return sorted(set(found))


def package_source(root,version):
    name=f'FreeAIGateway-v{version}-Source'
    output=root/'dist'/(name+'.zip')
    names=_collect_source_files(root)
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        for filename in filter(None,names):
            path=pathlib.PurePosixPath(filename)
            _require(not path.is_absolute() and '..' not in path.parts, 'Invalid path in git index')
            _require(not private_path(path) and path.suffix.lower() not in ('.exe','.pyc','.bak'), 'Unexpected private/generated tracked file')
            _require(not any(part in ('dist','build','runtime','.build_venv','.venv') for part in path.parts), 'Unexpected build artifact in git index')
            data=(root/filename).read_bytes()
            if path.suffix in ('.bat','.cmd'):
                data=data.replace(b'\r\n',b'\n').replace(b'\n',b'\r\n')
            archive.writestr(f'{name}/{filename}',data)
        guide=(f'Free AI Gateway v{version} 源码版\n\n'
               '解压后，在 gateway.py 所在目录执行：python gateway.py\n'
               '也可双击 run.bat。推荐安装 Python 3.12 或更新版本，无需 pip 安装运行依赖。\n'
               '此包不包含 EXE、个人配置、密钥或备份。已有 config.json 请自行保留。\n')
        archive.writestr(f'{name}/源码运行说明.txt',guide.encode('utf-8-sig'))
    return output


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--version',required=True)
    parser.add_argument('--platform',choices=['Windows','macOS','macOS-Intel','macOS-arm64'],required=True)
    args=parser.parse_args()
    root=pathlib.Path(__file__).resolve().parents[1]
    if args.platform=='Windows':
        outputs=[package_windows(root,args.version),package_source(root,args.version)]
    else:
        outputs=[package_macos(root,args.version,platform_label=args.platform)]
    checksum=root/'dist'/f'SHA256SUMS-{args.platform}.txt'
    checksum.write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in outputs),encoding='ascii')
    print('Packaged full application folder/source; no personal config, usage or backups included.')


if __name__=='__main__':
    main()
