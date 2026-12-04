"""Offline regression tests. Real config.json is never read or imported."""
import concurrent.futures
import contextlib
import http.client
import http.server
import importlib.util
import io
import json
import pathlib
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

import sys
sys.dont_write_bytecode = True
SOURCE = pathlib.Path(__file__).resolve().parents[1] / 'gateway.py'
spec = importlib.util.spec_from_file_location('audited_gateway', SOURCE)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
FAKE = 'offline-test-secret-ABC123xyz'


def addresses(ip):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 443))]


def channel(cid='ch_test', **kwargs):
    return dict(id=cid, name=cid, base_url='https://upstream.example/v1', api_key=FAKE,
                model='offline', priority=1, daily_limit=0, rpm_limit=0, enabled=True,
                use_proxy=False, proxy_url='', extra_headers={}, **kwargs)


@contextlib.contextmanager
def running(server):
    t = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02}, daemon=True)
    t.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        t.join(2)


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        p = pathlib.Path(self.temp.name)
        self.state = g.GatewayState(str(p / 'config.json'), str(p / 'usage.json'))
        self.state.config['channels'] = [channel()]
        self.state.config['gateway_api_key'] = 'gateway-test-only'
        self.state.config['admin_token'] = 'admin-test-only'

    def tearDown(self):
        self.temp.cleanup()

    def test_error_redaction_including_encoded_and_custom_secrets(self):
        s = self.state
        s.config['default_proxy'] = 'http://proxy-user:proxy-password@127.0.0.1:7890'
        s.config['channels'][0]['extra_headers'] = {'X-Secret': 'custom-header-secret'}
        secrets = s.collect_all_secrets()
        text = ' Bearer '+FAKE+' '+ ' '.join(secrets)
        result = g.sanitize_error_text(text, 9999, secrets)
        self.assertTrue(all(x not in result for x in secrets))
        result = g.sanitize_error_text(json.dumps({'error': {'message': 'bad '+FAKE}}), 999, secrets)
        self.assertNotIn(FAKE, result)
        s.add_log('error', FAKE, channel_name=FAKE, model=FAKE, detail=text)
        self.assertNotIn(FAKE, json.dumps(list(s.logs)))
        self.assertEqual(g.redact_object({'ok': False, 'error': 'a'}, ['a']), {'ok': False, 'error': '[REDACTED]'})
        weird = 'secret"with\\special/字符'
        self.assertNotIn(weird, g.sanitize_error_text(json.dumps({'message': weird}), secrets_to_redact=[weird]))

    def test_redirect_security(self):
        req = urllib.request.Request('https://upstream.example/models', headers={'Authorization': 'Bearer '+FAKE})
        h = g.SafeRedirectHandler()
        for url in ('https://other.example/models', 'http://127.0.0.1:9999/', 'https://upstream.example:444/models'):
            with self.assertRaises(urllib.error.URLError):
                h.redirect_request(req, None, 302, '', {}, url)
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            same = h.redirect_request(req, None, 302, '', {}, 'https://upstream.example/new-models')
        self.assertEqual(same.full_url, 'https://upstream.example/new-models')
        self.assertEqual(same.get_header('Authorization'), 'Bearer '+FAKE)

    def test_dns_and_invalid_urls_fail_closed(self):
        for ip in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '::ffff:127.0.0.1'):
            with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses(ip)):
                self.assertFalse(g.validate_upstream_url('https://upstream.example/v1')[0])
        with mock.patch.object(g.socket, 'getaddrinfo', side_effect=socket.gaierror()):
            self.assertFalse(g.validate_upstream_url('https://upstream.example', using_proxy=True)[0])
        for url in ('https://upstream.example:bad', 'https://[invalid', 'https://host/?key=secret', 'https://host/\r\nx:y'):
            self.assertFalse(g.validate_upstream_url(url)[0])
        self.assertFalse(g.validate_proxy_url('http://localhost:bad')[0])
        self.assertTrue(g.validate_upstream_url('http://127.0.0.1:11434/v1')[0])

    def test_actual_tls_connection_is_pinned_and_verifies_hostname(self):
        tls = mock.Mock()
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')), mock.patch.object(g.socket, 'create_connection') as connect:
            c = g.PinnedHTTPSConnection('upstream.example', context=mock.Mock())
            c._context = tls
            c.connect()
            self.assertEqual(connect.call_args.args[0], ('8.8.8.8', 443))
            self.assertEqual(tls.wrap_socket.call_args.kwargs['server_hostname'], 'upstream.example')
            c.close()

    def test_dns_rebinding_at_connect_is_blocked(self):
        with mock.patch.object(g.socket, 'getaddrinfo', side_effect=[addresses('8.8.8.8'), addresses('127.0.0.1')]), mock.patch.object(g.socket, 'create_connection') as connect:
            self.assertTrue(g.validate_upstream_url('https://upstream.example')[0])
            with self.assertRaises(OSError):
                g.PinnedHTTPSConnection('upstream.example').connect()
            connect.assert_not_called()

    def test_proxy_tunnel_uses_pinned_ip_and_original_tls_hostname(self):
        seen = []
        def tunnel(conn):
            seen.append(conn._tunnel_host)
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')), mock.patch.object(g.socket, 'create_connection') as connect, mock.patch.object(g.http.client.HTTPConnection, '_tunnel', tunnel):
            c = g.PinnedHTTPSConnection('127.0.0.1', 7890)
            c._context = mock.Mock()
            c.set_tunnel('upstream.example', 443)
            c.connect()
            self.assertEqual(connect.call_args.args[0], ('127.0.0.1', 7890))
            self.assertEqual(seen, ['8.8.8.8'])
            self.assertEqual(c._context.wrap_socket.call_args.kwargs['server_hostname'], 'upstream.example')
            self.assertEqual(c._tunnel_host, 'upstream.example')
            c.close()

    def test_daily_limit_is_atomic_persistent_and_counts_failures(self):
        s = self.state
        s.config['channels'][0]['daily_limit'] = 3
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            results = list(ex.map(lambda _: s.try_reserve_dispatch_slot('ch_test')[0], range(40)))
        self.assertEqual(sum(results), 3)
        self.assertEqual(s._get_today_entry('ch_test')['requests'], 0)
        restarted = g.GatewayState(s.config_path, s.usage_path)
        self.assertEqual(restarted._daily_dispatch_count('ch_test'), 3)
        self.assertEqual(s.pick_candidate_channels('auto')[0], [])
        self.assertEqual(s.get_public_config_snapshot()['channels'][0]['quota']['today_requests'], 3)

    def test_rpm_limit_atomic(self):
        s = self.state
        s.config['channels'][0]['rpm_limit'] = 2
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(lambda _: s.try_reserve_dispatch_slot('ch_test')[0], range(20)))
        self.assertEqual(sum(results), 2)

    def test_cooldown_and_unknown_pinned_channel_do_not_fallback(self):
        s = self.state
        s.config['channels'].append(channel('ch_other'))
        s._ensure_stat('ch_test')['cooldown_until'] = time.time()+100
        self.assertEqual(s.pick_candidate_channels('ch_test')[0], [])
        self.assertEqual(s.pick_candidate_channels('ch:missing')[0], [])
        self.assertEqual(s.pick_candidate_channels('ch_unknown')[0], [])
        self.assertEqual([x['id'] for x in s.pick_candidate_channels('auto')[0]], ['ch_other'])

    def test_clear_keep_and_unrelated_keys(self):
        s = self.state
        other = channel('ch_other')
        other['api_key'] = 'keep-other-key'
        s.config['channels'].append(other)
        data = dict(s.config['channels'][0], api_key='__KEEP__')
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            self.assertTrue(s.upsert_channel(data)[0])
            self.assertEqual(s.config['channels'][0]['api_key'], FAKE)
            data['api_key'] = '__CLEAR__'
            self.assertTrue(s.upsert_channel(data)[0])
        self.assertEqual(s.config['channels'][0]['api_key'], '')
        self.assertEqual(s.config['channels'][1]['api_key'], 'keep-other-key')

    def test_failed_persistence_prevents_dispatch(self):
        with mock.patch.object(self.state, '_save_json_atomic', side_effect=OSError()):
            self.assertFalse(self.state.try_reserve_dispatch_slot('ch_test')[0])
        self.assertEqual(self.state._daily_dispatch_count('ch_test'), 0)

    def test_share_export_excludes_proxy_and_header_secrets(self):
        s = self.state
        s.config['default_proxy'] = 'http://proxy-user:proxy-password@127.0.0.1:7890'
        s.config['channels'][0]['extra_headers'] = {'X-Secret':'custom-header-secret'}
        bundle = s.export_config_bundle()
        data = json.dumps(bundle)
        for secret in (FAKE, 'admin-test-only', 'gateway-test-only', 'proxy-user', 'proxy-password', 'custom-header-secret'):
            self.assertNotIn(secret, data)
        full = s.export_config_bundle(include_keys=True)
        self.assertEqual(full['channels'][0]['api_key'], FAKE)
        self.assertNotIn('admin-test-only', json.dumps(full))

    def request(self, server, path, body=None, headers=None):
        c = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
        try:
            c.request('POST' if body is not None else 'GET', path, body=body, headers=headers or {})
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def test_http_auth_host_origin_and_error_redaction(self):
        server = g.ThreadingHTTPServer(('127.0.0.1', 0), g.make_handler_class(self.state))
        with running(server):
            self.assertEqual(self.request(server, '/health')[0], 200)
            self.assertEqual(self.request(server, '/v1/models')[0], 401)
            self.assertEqual(self.request(server, '/api/admin/state')[0], 401)
            self.assertEqual(self.request(server, '/health', headers={'Host':'evil.example'})[0], 403)
            self.assertEqual(self.request(server, '/health', headers={'Origin':'https://evil.example'})[0], 403)
            self.assertEqual(self.request(server, '/v1/models', headers={'Authorization':'Bearer gateway-test-only'})[0], 200)
            code, body = self.request(server, '/'+FAKE)
            self.assertEqual(code, 404)
            self.assertNotIn(FAKE.encode(), body)
            with mock.patch.object(g, 'open_upstream_request', return_value=(401, {}, 'invalid Bearer '+FAKE, 0)):
                code, body = self.request(server, '/v1/chat/completions', json.dumps({'model':'ch_test','messages':[]}), {'Authorization':'Bearer gateway-test-only'})
            self.assertEqual(code, 401)
            self.assertNotIn(FAKE.encode(), body)
            json.loads(body)

    def test_loopback_upstream_end_to_end(self):
        received = []
        class Upstream(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
                body = b'{"choices":[{"message":{"role":"assistant","content":"OK"}}]}'
                self.send_response(200)
                self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *a): pass
        upstream = http.server.ThreadingHTTPServer(('127.0.0.1',0), Upstream)
        self.state.config['channels'][0]['base_url'] = f'http://127.0.0.1:{upstream.server_port}/v1'
        server = g.ThreadingHTTPServer(('127.0.0.1',0), g.make_handler_class(self.state))
        with running(upstream), running(server):
            code, body = self.request(server, '/v1/chat/completions', json.dumps({'model':'ch_test','messages':[{'role':'user','content':'offline only'}]}), {'Authorization':'Bearer gateway-test-only'})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)['choices'][0]['message']['content'], 'OK')
        self.assertEqual(len(received),1)
        self.assertEqual(received[0]['model'],'offline')

    def test_connection_limit_and_client_timeout(self):
        handler = g.make_handler_class(self.state)
        handler.timeout = .15
        server = g.ThreadingHTTPServer(('127.0.0.1',0), handler, max_concurrent=1)
        with running(server):
            with socket.create_connection(('127.0.0.1',server.server_port), timeout=2) as slow:
                slow.sendall(b'GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n')
                deadline=time.monotonic()+1
                while server._conn_semaphore._value and time.monotonic()<deadline:
                    time.sleep(.005)
                self.assertEqual(server._conn_semaphore._value, 0)
                try:
                    code,_ = self.request(server,'/health')
                    self.assertEqual(code,503)
                except ConnectionError:
                    # Windows may reset rejected connections with unread incoming bytes.
                    pass
                try:
                    self.assertEqual(slow.recv(1), b'')
                except ConnectionError:
                    pass
            deadline=time.monotonic()+2
            while not server._conn_semaphore._value and time.monotonic()<deadline:
                time.sleep(.005)
            self.assertEqual(self.request(server,'/health')[0],200)

    def test_compatibility_retry_obeys_daily_limit(self):
        self.state.config['channels'][0]['daily_limit'] = 1
        server = g.ThreadingHTTPServer(('127.0.0.1',0), g.make_handler_class(self.state))
        with running(server), mock.patch.object(g, 'open_upstream_request', return_value=(400, {}, 'system role not enabled', 0)) as send:
            code,_ = self.request(server, '/v1/chat/completions', json.dumps({'model':'ch_test','messages':[]}), {'Authorization':'Bearer gateway-test-only'})
        self.assertEqual(code,429)
        self.assertEqual(send.call_count,1)

    def test_admin_channel_test_obeys_daily_limit(self):
        self.state.config['channels'][0]['daily_limit'] = 1
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')), mock.patch.object(g, 'open_upstream_request', return_value=(400, {}, 'offline failure', 0)) as send:
            g.test_single_channel(self.state, 'ch_test')
            result = g.test_single_channel(self.state, 'ch_test')
        self.assertEqual(result['status'],429)
        self.assertEqual(send.call_count,1)

    def test_inflight_replaced_key_is_redacted(self):
        server = g.ThreadingHTTPServer(('127.0.0.1',0), g.make_handler_class(self.state))
        def upstream(channel,payload,timeout,proxy):
            self.state.config['channels'][0]['api_key'] = 'replacement-key-only'
            return 401, {}, 'Credential rejected: '+channel['api_key'], 0
        with running(server), mock.patch.object(g,'open_upstream_request',side_effect=upstream):
            status,body=self.request(server,'/v1/chat/completions',json.dumps({'model':'ch_test','messages':[]}),{'Authorization':'Bearer gateway-test-only'})
        self.assertEqual(status,401)
        self.assertNotIn(FAKE.encode(),body)
        self.assertNotIn(FAKE,json.dumps(list(self.state.logs)))

    def test_import_cancels_when_backup_fails(self):
        original = json.dumps(self.state.config,sort_keys=True)
        with mock.patch.object(self.state,'_save_json_atomic',side_effect=OSError('backup failed')):
            ok,_ = self.state.import_config_bundle({'channels':[]},mode='replace')
        self.assertFalse(ok)
        self.assertEqual(json.dumps(self.state.config,sort_keys=True),original)

    def test_import_rolls_back_memory_when_commit_fails(self):
        original = json.dumps(self.state.config,sort_keys=True)
        save = self.state._save_json_atomic
        def fail_commit(path,value):
            if path == self.state.config_path:
                raise OSError('disk full')
            return save(path,value)
        with mock.patch.object(self.state,'_save_json_atomic',side_effect=fail_commit):
            ok,_ = self.state.import_config_bundle({'channels':[]},mode='replace')
        self.assertFalse(ok)
        self.assertEqual(json.dumps(self.state.config,sort_keys=True),original)

    def test_proxy_query_is_rejected_and_legacy_export_is_scrubbed(self):
        url = 'http://127.0.0.1:7890/?token=legacy-proxy-secret'
        self.assertFalse(g.validate_proxy_url(url)[0])
        self.state.config['default_proxy']=url
        self.assertNotIn('legacy-proxy-secret',json.dumps(self.state.export_config_bundle()))
        self.assertTrue(g.validate_proxy_url('http://user:password@127.0.0.1:7890/')[0])

    def test_continuous_trickle_hits_absolute_deadline(self):
        handler = g.make_handler_class(self.state)
        handler.timeout = .15
        server = g.ThreadingHTTPServer(('127.0.0.1',0),handler,max_concurrent=1)
        with mock.patch.object(g,'MAX_CLIENT_REQUEST_SECONDS',.20), running(server):
            with socket.create_connection(('127.0.0.1',server.server_port),timeout=2) as sock:
                sock.sendall(b'GET /health HTTP/1.1\r\nX-Test: ')
                start=time.monotonic()
                while time.monotonic()-start < .40:
                    try:
                        sock.sendall(b'x')
                    except OSError:
                        break
                    time.sleep(.03)
                deadline=time.monotonic()+1
                while not server._conn_semaphore._value and time.monotonic()<deadline:
                    time.sleep(.005)
                self.assertEqual(server._conn_semaphore._value,1)

    def test_frozen_config_directory_is_persistent(self):
        executable=pathlib.Path(self.temp.name)/'portable'/'FreeAIGateway.exe'
        resource=pathlib.Path(self.temp.name)/'unpacked'
        with mock.patch.object(g.sys,'frozen',True,create=True), mock.patch.object(g.sys,'executable',str(executable)), mock.patch.object(g.sys,'_MEIPASS',str(resource),create=True):
            data,assets=g.get_runtime_dirs()
        self.assertEqual(pathlib.Path(data),executable.parent)
        self.assertEqual(pathlib.Path(assets),resource)

    def test_favicon_routes(self):
        server=g.ThreadingHTTPServer(('127.0.0.1',0),g.make_handler_class(self.state))
        with running(server):
            status,png=self.request(server,'/favicon.png')
            icon_status,ico=self.request(server,'/favicon.ico')
        self.assertEqual(status,200)
        self.assertTrue(png.startswith(b'\x89PNG\r\n\x1a\n'))
        self.assertEqual(icon_status,200)
        self.assertTrue(ico.startswith(b'\x00\x00\x01\x00'))

    def test_english_windows_output_can_print_chinese(self):
        buffer=io.BytesIO()
        stream=io.TextIOWrapper(buffer,encoding='cp1252')
        with mock.patch.object(g.sys,'stdout',stream), mock.patch.object(g.sys,'stderr',stream):
            g.configure_console_output()
            print('网关启动成功')
            stream.flush()
        self.assertEqual(buffer.getvalue().decode('utf-8').strip(),'网关启动成功')


if __name__ == '__main__':
    unittest.main(verbosity=2)
