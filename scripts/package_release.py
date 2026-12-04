"""Package only explicitly allowed public files, then produce SHA-256 checksums."""
import argparse
import hashlib
import pathlib
import zipfile

parser=argparse.ArgumentParser()
parser.add_argument('--version',required=True)
parser.add_argument('--platform',choices=['Windows','macOS'],required=True)
args=parser.parse_args()
root=pathlib.Path(__file__).resolve().parents[1]
name=f'FreeAIGateway-v{args.version}'
binary=root/'dist'/(name+'.exe' if args.platform=='Windows' else name)
archive=root/'dist'/f'{name}-{args.platform}.zip'
with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as output:
    for path in [binary,root/'README.md',root/'LICENSE',root/'config.example.json',root/'RELEASE_NOTES.md']:
        output.write(path,arcname=path.name)
checksum=root/'dist'/f'SHA256SUMS-{args.platform}.txt'
checksum.write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n'
                          for p in [binary,archive] if args.platform=='Windows' or p==archive),encoding='utf-8')
print('Packaged public binary/documentation only; no config.json, usage or backups included.')
