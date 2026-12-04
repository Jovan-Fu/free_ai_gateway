"""Test a disposable copy of a packaged binary. Never uses a real user's config."""
import argparse
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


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
            original_admin=config['admin_token']
            original_gateway=config['gateway_api_key']
        finally:
            stop(process)
        config['channels'][0]['api_key']='synthetic-persistence-check-only'
        config_path.write_text(json.dumps(config),encoding='utf-8')
        process=launch()
        try:
            restored=json.loads(config_path.read_text(encoding='utf-8'))
            assert restored['admin_token']==original_admin
            assert restored['gateway_api_key']==original_gateway
            assert restored['channels'][0]['api_key']=='synthetic-persistence-check-only'
        finally:
            stop(process)
    print('PASS: startup, page/icons, authentication, restart persistence' +
          (', directory dependencies and no _MEI cache extraction' if args.expect_onedir else ''))


if __name__=='__main__':
    main()
