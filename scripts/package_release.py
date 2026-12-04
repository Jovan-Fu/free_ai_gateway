"""Publish complete directory bundles and allowlisted source files without user configuration."""
import argparse
import hashlib
import pathlib
import subprocess
import zipfile

DOCUMENTS=('README.md','LICENSE','config.example.json','RELEASE_NOTES.md')
PRIVATE_NAMES={'config.json','usage_stats.json'}


def private_path(path):
    return (path.name in PRIVATE_NAMES or path.name.startswith('config.json.') or
            any(part in ('.git','.security-backups','__pycache__') for part in path.parts))


def package_windows(root,version):
    name=f'FreeAIGateway-v{version}'
    bundle=root/'dist'/name
    binary=bundle/(name+'.exe')
    assert binary.is_file() and (bundle/'_internal').is_dir(), 'Build a complete --onedir bundle first'
    files=[binary]+[p for p in sorted((bundle/'_internal').rglob('*')) if p.is_file()]
    assert all(not private_path(p.relative_to(bundle)) for p in files), 'Unexpected private file in dependencies'
    output=root/'dist'/f'{name}-Windows-Portable.zip'
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path,arcname=f'{name}/{path.relative_to(bundle).as_posix()}')
        for document in DOCUMENTS:
            archive.write(root/document,arcname=f'{name}/{document}')
    return output


def package_macos(root,version):
    name=f'FreeAIGateway-v{version}'
    output=root/'dist'/f'{name}-macOS.zip'
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        for path in [root/'dist'/name]+[root/document for document in DOCUMENTS]:
            archive.write(path,arcname=path.name)
    return output


def package_source(root,version):
    name=f'FreeAIGateway-v{version}-Source'
    output=root/'dist'/(name+'.zip')
    names=subprocess.check_output(['git','-C',str(root),'ls-files','-z']).decode('utf-8').split('\0')
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        for filename in filter(None,names):
            path=pathlib.PurePosixPath(filename)
            assert not path.is_absolute() and '..' not in path.parts
            assert not private_path(path) and path.suffix not in ('.exe','.pyc','.bak'), 'Unexpected private/generated tracked file'
            assert not any(part in ('dist','build','runtime') for part in path.parts)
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
    parser.add_argument('--platform',choices=['Windows','macOS'],required=True)
    args=parser.parse_args()
    root=pathlib.Path(__file__).resolve().parents[1]
    if args.platform=='Windows':
        outputs=[package_windows(root,args.version),package_source(root,args.version)]
    else:
        outputs=[package_macos(root,args.version)]
    checksum=root/'dist'/f'SHA256SUMS-{args.platform}.txt'
    checksum.write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in outputs),encoding='ascii')
    print('Packaged full application folder/source; no personal config, usage or backups included.')


if __name__=='__main__':
    main()
