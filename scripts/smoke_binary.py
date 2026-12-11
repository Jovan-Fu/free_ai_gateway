"""Test a disposable copy of a packaged binary. Never uses a real user's config."""
import argparse
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import gateway as _gateway

DISALLOWED_BUNDLE_PREFIXES = ('cryptography', 'markupsafe', 'jinja2', 'setuptools', 'pkg_resources')


def _unwrap_secret(val: str) -> str:
    if os.name == 'nt' and str(val or '').startswith(_gateway.DPAPI_ENC_PREFIX):
        plain, ok = _gateway.dpapi_decrypt_secret(val)
        assert ok and plain, 'Failed to DPAPI-decrypt disk secret on current Windows user'
        return plain
    return str(val or '')


def stop(process):
    if process.poll() is None:
        if os.name == 'nt':
            result=subprocess.run(['taskkill','/PID',str(process.pid),'/T','/F'],
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False)
            if result.returncode and process.poll() is None:
                process.terminate()
        else:
            os.killpg(process.pid,signal.SIGTERM)
        process.wait(timeout=10)
        if os.name == 'nt':
            time.sleep(.2)  # Allow child-process handles and antivirus file handles to close.


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('binary',type=pathlib.Path)
    parser.add_argument('--version',required=True)
    parser.add_argument('--expect-onedir',action='store_true')
    args=parser.parse_args()
    client=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with tempfile.TemporaryDirectory(prefix='gateway-binary-smoke-',ignore_cleanup_errors=True) as directory:
        directory=pathlib.Path(directory)
        exe=directory/args.binary.name
        shutil.copy2(args.binary,exe)
        dependencies=args.binary.parent/'_internal'
        if args.expect_onedir:
            assert dependencies.is_dir(), 'Directory bundle must include _internal'
            assert (dependencies/'certifi'/'cacert.pem').is_file(), 'Directory bundle must include bundled certifi/cacert.pem root CAs'
            leaked = [
                p.relative_to(dependencies).as_posix()
                for p in dependencies.rglob('*')
                if any(part.lower().startswith(DISALLOWED_BUNDLE_PREFIXES) for part in p.relative_to(dependencies).parts)
            ]
            assert not leaked, f'Unexpected unused packages in _internal: {leaked[:8]}'
        if dependencies.is_dir():
            shutil.copytree(dependencies,directory/'_internal')
        cache=directory/'runtime-cache'
        cache.mkdir()
        child_env=dict(os.environ,TEMP=str(cache),TMP=str(cache),TMPDIR=str(cache))
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            port=sock.getsockname()[1]
        base=f'http://127.0.0.1:{port}'
        def read(path):
            with client.open(base+path,timeout=2) as response:
                return response.status,response.read(),response.headers
        def launch():
            process=subprocess.Popen([str(exe),'--no-browser','--port',str(port)],cwd=directory,
                                     env=child_env,
                                     stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
                                     creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0,
                                     start_new_session=os.name!='nt')
            try:
                deadline=time.monotonic()+45
                while time.monotonic()<deadline:
                    if process.poll() is not None:
                        diagnostic=process.stderr.read().decode('utf-8',errors='replace')
                        config_path=directory/'config.json'
                        if config_path.exists():
                            generated=json.loads(config_path.read_text(encoding='utf-8'))
                            secret_values=[generated.get('admin_token',''),generated.get('gateway_api_key','')]
                            secret_values += [x.get('api_key','') for x in generated.get('channels',[])]
                            for value in secret_values:
                                if value:
                                    diagnostic=diagnostic.replace(value,'[REDACTED]')
                        raise RuntimeError('Binary exited before readiness: '+diagnostic[-4000:])
                    try:
                        _,body,_=read('/health')
                        assert json.loads(body)['version']==args.version
                        if args.expect_onedir:
                            assert not list(cache.glob('_MEI*')), 'Bundle must not self-extract to TEMP'
                        return process
                    except (urllib.error.URLError,TimeoutError,ConnectionError):
                        time.sleep(.2)
                raise RuntimeError('Binary readiness timeout')
            except BaseException:
                stop(process)
                raise
        process=launch()
        try:
            assert b'Free AI Gateway' in read('/')[1]
            assert read('/favicon.png')[1].startswith(b'\x89PNG\r\n\x1a\n')
            assert read('/favicon.ico')[1].startswith(b'\x00\x00\x01\x00')
            for path in ('/api/admin/state','/v1/models'):
                try:
                    read(path)
                    raise AssertionError('Unauthenticated endpoint was accessible')
                except urllib.error.HTTPError as error:
                    assert error.code==401
            config_path=directory/'config.json'
            assert config_path.exists(), 'Config must be next to executable'
            config=json.loads(config_path.read_text(encoding='utf-8'))
            original_admin_disk=config['admin_token']
            original_gateway_disk=config['gateway_api_key']
            if os.name == 'nt':
                assert original_admin_disk.startswith('enc:v1:'), 'Windows DPAPI should encrypt admin_token on disk'
                assert original_gateway_disk.startswith('enc:v1:'), 'Windows DPAPI should encrypt gateway_api_key on disk'
            original_admin=_unwrap_secret(original_admin_disk)
            original_gateway=_unwrap_secret(original_gateway_disk)
            assert original_admin.startswith('adm-')
            assert original_gateway.startswith('fgw-')
        finally:
            stop(process)
        config['channels'][0]['api_key']='synthetic-persistence-check-only'
        config_path.write_text(json.dumps(config),encoding='utf-8')
        process=launch()
        try:
            restored=json.loads(config_path.read_text(encoding='utf-8'))
            if os.name == 'nt':
                assert restored['admin_token'].startswith('enc:v1:'), 'admin_token must stay DPAPI-encrypted on disk'
                assert restored['gateway_api_key'].startswith('enc:v1:'), 'gateway_api_key must stay DPAPI-encrypted on disk'
                assert original_admin not in restored['admin_token']
                assert original_gateway not in restored['gateway_api_key']
            assert _unwrap_secret(restored['admin_token'])==original_admin
            assert _unwrap_secret(restored['gateway_api_key'])==original_gateway
            stored_key=restored['channels'][0]['api_key']
            if os.name == 'nt':
                assert stored_key.startswith('enc:v1:'), 'Windows DPAPI should encrypt upstream api_key on disk'
                assert 'synthetic-persistence-check-only' not in stored_key
            else:
                assert stored_key=='synthetic-persistence-check-only'
            req=urllib.request.Request(base+'/api/admin/state', headers={'X-Admin-Token': original_admin})
            with client.open(req, timeout=2) as state_resp:
                snap=json.loads(state_resp.read().decode('utf-8'))
            assert snap['channels'][0]['has_api_key'] is True
            assert snap['channels'][0]['api_key_masked']=='synt****only'
            assert 'path' not in (snap.get('log_file') or {}), 'log_file must not expose host absolute path'
        finally:
            stop(process)
    if sys.platform == 'darwin':
        ctx = _gateway._create_verified_ssl_context()
        ca_cnt = int((ctx.cert_store_stats() or {}).get('x509_ca', 0))
        assert ca_cnt > 0, 'macOS SSLContext must load system root CAs (/etc/ssl/cert.pem)'
    print('PASS: startup, page/icons, authentication, restart persistence' +
          (', directory dependencies and no _MEI cache extraction' if args.expect_onedir else ''))


if __name__=='__main__':
    main()
