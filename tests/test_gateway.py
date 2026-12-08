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

    def test_v140_default_weights_cohere_and_context_defaults(self):
        defaults = self.state._default_config()
        self.assertEqual(defaults['max_history_messages'], 0)
        self.assertEqual(defaults['max_temperature'], 0.5)
        self.assertTrue(defaults['enable_context_guard'])
        self.assertTrue(defaults['strip_reasoning_effort'])
        by_model = {c['model']: c for c in defaults['channels']}
        self.assertEqual(by_model['gemini-4-hydrogen']['priority'], 1)
        self.assertEqual(by_model['gemini-3.8-flash']['priority'], 1)
        self.assertEqual(by_model['nvidia/nemotron-3.5-super-vl-120b-a12b']['priority'], 1)
        self.assertEqual(by_model['command-a-plus-05-2026']['priority'], 1)
        self.assertEqual(by_model['gemini-3.5-flash-lite']['priority'], 2)
        self.assertEqual(by_model['gemini-3.1-flash-lite']['priority'], 2)
        self.assertFalse(by_model['openrouter/free']['enabled'])
        self.assertEqual(by_model['openrouter/free']['priority'], 4)
        bundle_map = {m: p for _, m, p, _, _ in g.GOOGLE_FREE_BUNDLE}
        self.assertEqual(bundle_map['gemini-4-hydrogen'], 1)
        self.assertEqual(bundle_map['gemini-3.8-flash'], 1)
        self.assertEqual(bundle_map['gemini-3.5-flash-lite'], 2)
        self.assertIn('cohere', {p['id'] for p in g.PROVIDER_PORTALS})

    def test_v140_context_guard_and_temperature_cap(self):
        orig_msgs = [
            {'role': 'system', 'content': 'Follow steps 1-2-3 strictly.'},
            {'role': 'user', 'content': 'Hi'},
            {'role': 'assistant', 'content': 'Step 1 done'},
            {'role': 'user', 'content': 'Continue'},
        ]
        payload = {'model': 'auto', 'temperature': 0.9, 'messages': orig_msgs}
        out, trimmed = g.clean_openai_payload(payload, 'gemini-4-hydrogen', 0, max_temperature=0.5, enable_context_guard=True)
        self.assertEqual(trimmed, 0)
        self.assertEqual(out['temperature'], 0.5)
        self.assertIn(g.CONTEXT_GUARD_MARKER, out['messages'][0]['content'])
        # Caller input must not be mutated and second pass must stay idempotent
        self.assertNotIn(g.CONTEXT_GUARD_MARKER, orig_msgs[0]['content'])
        out2, _ = g.clean_openai_payload(out, 'gemini-4-hydrogen', 0, max_temperature=0.5, enable_context_guard=True)
        self.assertEqual(out2['messages'][0]['content'].count(g.CONTEXT_GUARD_MARKER), 1)
        # Lower client temperature is preserved; omitted temperature receives cap
        out_low, _ = g.clean_openai_payload({'model': 'auto', 'temperature': 0.2, 'messages': orig_msgs}, 'm', 0, max_temperature=0.5, enable_context_guard=False)
        self.assertEqual(out_low['temperature'], 0.2)
        self.assertNotIn(g.CONTEXT_GUARD_MARKER, out_low['messages'][0]['content'])
        out_omit, _ = g.clean_openai_payload({'model': 'auto', 'messages': [{'role': 'user', 'content': 'ping'}]}, 'm', 0, max_temperature=0.4, enable_context_guard=True)
        self.assertEqual(out_omit['temperature'], 0.4)
        self.assertEqual(len(out_omit['messages']), 1)

    def test_v140_settings_and_export_import_roundtrip(self):
        ok, _ = self.state.update_settings({'max_history_messages': 0, 'max_temperature': 0.35, 'enable_context_guard': False})
        self.assertTrue(ok)
        snap = self.state.get_public_config_snapshot()
        self.assertEqual(snap['max_temperature'], 0.35)
        self.assertFalse(snap['enable_context_guard'])
        bundle = self.state.export_config_bundle(include_keys=False)
        self.assertEqual(bundle['settings']['max_temperature'], 0.35)
        self.assertFalse(bundle['settings']['enable_context_guard'])
        self.state.update_settings({'max_temperature': 0.8, 'enable_context_guard': True})
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            ok_imp, _ = self.state.import_config_bundle(bundle, mode='merge', import_settings=True)
        self.assertTrue(ok_imp)
        self.assertEqual(self.state.config['max_temperature'], 0.35)
        self.assertFalse(self.state.config['enable_context_guard'])

    def test_v152_nvidia_bundle_import_and_multi_account_isolation(self):
        self.state.config['channels'] = []
        ok1, msg1 = self.state.batch_import_nvidia_bundle('synthetic-nvidia-key-1')
        self.assertTrue(ok1, msg1)
        self.assertEqual(len(self.state.config['channels']), len(g.NVIDIA_FREE_BUNDLE))
        by_m = {c['model']: c for c in self.state.config['channels']}
        self.assertEqual(by_m['nvidia/nemotron-3.5-super-vl-120b-a12b']['priority'], 1)
        self.assertEqual(by_m['mistralai/mistral-large-4-1t-a52b']['priority'], 1)
        self.assertEqual(by_m['nvidia/nemotron-3.5-lightning-30b-a3b']['priority'], 2)
        self.assertEqual(by_m['nvidia/nemotron-3.5-super-vl-120b-a12b']['rpm_limit'], 40)

        # Second account must NOT overwrite first account's key
        ok2, _ = self.state.batch_import_nvidia_bundle('synthetic-nvidia-key-2', account_tag='号2')
        self.assertTrue(ok2)
        self.assertEqual(len(self.state.config['channels']), len(g.NVIDIA_FREE_BUNDLE) * 2)
        acc1_keys = {c['api_key'] for c in self.state.config['channels'] if '[号2]' not in c['name']}
        acc2_keys = {c['api_key'] for c in self.state.config['channels'] if '[号2]' in c['name']}
        self.assertEqual(acc1_keys, {'synthetic-nvidia-key-1'})
        self.assertEqual(acc2_keys, {'synthetic-nvidia-key-2'})

        # Reuse key from existing channel ID works
        first_id = self.state.config['channels'][0]['id']
        ok3, _ = self.state.batch_import_nvidia_bundle('', account_tag='复用', reuse_key_from_channel_id=first_id)
        self.assertTrue(ok3)
        reused_keys = {c['api_key'] for c in self.state.config['channels'] if '[复用]' in c['name']}
        self.assertEqual(reused_keys, {'synthetic-nvidia-key-1'})

    def test_v152_strip_reasoning_effort_and_422_retry(self):
        # 1. Proactive stripping when enabled
        out, _ = g.clean_openai_payload(
            {'model': 'auto', 'reasoning_effort': 'medium', 'messages': [{'role': 'user', 'content': 'hi'}]},
            'command-a-03-2025',
            0,
            strip_reasoning_effort=True,
        )
        self.assertNotIn('reasoning_effort', out)

        # 2. Settings & export/import roundtrip
        ok, _ = self.state.update_settings({'strip_reasoning_effort': False})
        self.assertTrue(ok)
        self.assertFalse(self.state.get_public_config_snapshot()['strip_reasoning_effort'])
        bundle = self.state.export_config_bundle(include_keys=False)
        self.assertFalse(bundle['settings']['strip_reasoning_effort'])
        self.state.update_settings({'strip_reasoning_effort': True})
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            self.assertTrue(self.state.import_config_bundle(bundle, mode='merge', import_settings=True)[0])
        self.assertFalse(self.state.config['strip_reasoning_effort'])

        # 3. Even with strip_reasoning_effort=False, 422 on reasoning_effort triggers clean auto-retry
        seen_payloads = []
        class FakeOKResp:
            def read(self, n=-1):
                return b'{"choices":[{"message":{"role":"assistant","content":"OK"}}]}'
            def close(self):
                pass
        def fake_upstream(ch, payload, timeout, proxy):
            seen_payloads.append(dict(payload))
            if 'reasoning_effort' in payload:
                return 422, {}, "unprocessable entity: reasoning_effort 'medium' is unsupported", 0
            return 200, {'content-type': 'application/json'}, FakeOKResp(), 0

        server = g.ThreadingHTTPServer(('127.0.0.1', 0), g.make_handler_class(self.state))
        with running(server), mock.patch.object(g, 'open_upstream_request', side_effect=fake_upstream):
            code, body = self.request(
                server,
                '/v1/chat/completions',
                json.dumps({'model': 'ch_test', 'reasoning_effort': 'medium', 'messages': [{'role': 'user', 'content': 'hi'}]}),
                {'Authorization': 'Bearer gateway-test-only'},
            )
        self.assertEqual(code, 200)
        self.assertEqual(len(seen_payloads), 2)
        self.assertIn('reasoning_effort', seen_payloads[0])
        self.assertNotIn('reasoning_effort', seen_payloads[1])
        self.assertEqual(json.loads(body)['choices'][0]['message']['content'], 'OK')

    def test_v140_cn_model_filter_default_and_zero_false_positives(self):
        cn_models = [
            'deepseek-ai/deepseek-r1',
            'deepseek/deepseek-chat:free',
            'deepseek-r1-distill-llama-70b',
            'qwen/qwen3-235b-a22b',
            'qwen/qwq-32b',
            '@cf/qwen/qwen1.5-14b-chat-awq',
            'z-ai/glm4.7',
            'thudm/glm-4-9b-chat',
            'moonshotai/kimi-k2-instruct',
            'minimaxai/minimax-m2',
            'baichuan-inc/baichuan2-13b-chat',
            '01-ai/yi-large',
            'baidu/ernie-4.5-300b',
            'tencent/hunyuan-large',
            'bytedance/seed-oss-36b-instruct',
            'stepfun-ai/step-2-16k',
            'shanghai-ai-lab/internlm2.5-20b-chat',
            'openbmb/minicpm-v-2.6',
            'xiaomi/mimo-v2-flash',
        ]
        western_models = [
            'gemini-4-hydrogen',
            'gemini-3.8-flash',
            'gemini-3.5-flash-lite',
            'gemma-4-31b-it',
            '@cf/google/gemma-4-26b-a4b-it',
            'meta/llama-3.3-70b-instruct',
            'meta/llama-4-maverick-17b-128e-instruct',
            'nvidia/llama-3.3-nemotron-super-49b-v1',
            'mistralai/mistral-large-2-instruct',
            'mistralai/codestral-22b-instruct-v0.1',
            'command-a-03-2025',
            'command-a-plus-05-2026',
            'c4ai-aya-expanse-32b',
            'openai/gpt-oss-120b',
            'anthropic/claude-3.7-sonnet',
            'x-ai/grok-3',
            'microsoft/phi-4',
            'ibm/granite-3.3-8b-instruct',
            'ai21labs/jamba-1.5-large',
            'allenai/olmo-2-32b',
            'tiiuae/falcon-3-10b',
            'amazon/nova-pro-v1',
            'openrouter/free',
        ]
        for m in cn_models:
            self.assertTrue(g.is_china_model_id(m), f'Expected CN model filtered: {m}')
        for m in western_models:
            self.assertFalse(g.is_china_model_id(m), f'False positive on Western model: {m}')

        fake_body = json.dumps({'data': [{'id': m} for m in cn_models + western_models]}).encode('utf-8')
        class FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return fake_body
        fake_opener = mock.Mock()
        fake_opener.open.return_value = FakeResp()

        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')), mock.patch.object(g, 'build_opener', return_value=fake_opener):
            res_default = g.fetch_upstream_models(self.state, {'base_url': 'https://integrate.api.nvidia.com/v1', 'api_key': FAKE, 'use_proxy': False})
            res_all = g.fetch_upstream_models(self.state, {'base_url': 'https://integrate.api.nvidia.com/v1', 'api_key': FAKE, 'use_proxy': False, 'exclude_cn_models': False})
        self.assertTrue(res_default['ok'])
        self.assertEqual(res_default['filtered_cn_count'], len(cn_models))
        self.assertEqual(set(res_default['models']), set(western_models))
        self.assertTrue(res_all['ok'])
        self.assertEqual(res_all['filtered_cn_count'], 0)
        self.assertEqual(set(res_all['models']), set(cn_models + western_models))

    def test_cgnat_and_non_global_ips_are_blocked(self):
        for ip in ('100.64.0.1', '100.100.100.200', '::ffff:100.100.100.200', '192.0.2.1', '198.18.0.1', '2002:7f00:0001::1'):
            with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses(ip)):
                self.assertFalse(g.validate_upstream_url('https://upstream.example/v1')[0], f'Expected blocked IP: {ip}')

    def test_placeholder_secrets_from_example_are_replaced(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            cfg = {
                'gateway_api_key': '首次启动由程序自动生成随机密钥',
                'admin_token': '首次启动由程序自动生成随机管理口令',
                'channels': [],
            }
            (p / 'config.json').write_text(json.dumps(cfg, ensure_ascii=False), encoding='utf-8')
            st = g.GatewayState(str(p / 'config.json'), str(p / 'usage.json'))
            self.assertTrue(st.config['gateway_api_key'].startswith('fgw-'))
            self.assertTrue(st.config['admin_token'].startswith('adm-'))
            self.assertNotIn('首次启动', st.config['gateway_api_key'])
            self.assertNotIn('首次启动', st.config['admin_token'])

    def test_exact_domain_matching_blocks_openrouter_key_exfiltration(self):
        s = self.state
        s.config['channels'][0]['base_url'] = 'https://evil.example/openrouter.ai/v1'
        with mock.patch.object(g, 'build_opener') as opener_fn:
            res = g.query_channel_live_quota(s, 'ch_test')
        self.assertTrue(res['ok'])
        opener_fn.assert_not_called()
        self.assertFalse(g._host_matches_domain('https://openrouter.ai.evil.example/v1', 'openrouter.ai', allow_subdomains=True))
        self.assertTrue(g._host_matches_domain('https://openrouter.ai/api/v1', 'openrouter.ai', allow_subdomains=True))

    def test_control_chars_forbidden_headers_and_snapshot_masking(self):
        s = self.state
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            self.assertFalse(s.upsert_channel(dict(channel(), model='gpt-4\r\nX-Injected: 1'))[0])
            self.assertFalse(s.upsert_channel(dict(channel(), name='bad\x00name'))[0])
            self.assertFalse(g.validate_proxy_url('http://127.0.0.1:7890\x00')[0])
            ok, _ = s.upsert_channel(dict(channel(), extra_headers={
                'X-Custom-Auth': 'super-secret-header-value',
                'Transfer-Encoding': 'chunked',
                'Proxy-Authorization': 'Basic abc',
                'Bad Header': 'nope',
            }))
            self.assertTrue(ok)
        stored_hdrs = s.config['channels'][0]['extra_headers']
        self.assertEqual(stored_hdrs, {'X-Custom-Auth': 'super-secret-header-value'})
        snap = s.get_public_config_snapshot()
        self.assertNotIn('super-secret-header-value', json.dumps(snap))

    def test_single_channel_inflight_key_redaction(self):
        def upstream(ch, payload, timeout, proxy):
            self.state.config['channels'][0]['api_key'] = 'replacement-key-only'
            return 401, {}, 'Bad key ' + ch['api_key'], 0
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')), mock.patch.object(g, 'open_upstream_request', side_effect=upstream):
            res = g.test_single_channel(self.state, 'ch_test')
        self.assertFalse(res['ok'])
        self.assertNotIn(FAKE, res['message'])
        self.assertNotIn(FAKE, json.dumps(list(self.state.logs)))

    def test_bootstrap_single_use_csp_nonce_and_strict_admin_origin(self):
        server = g.ThreadingHTTPServer(('127.0.0.1', 0), g.make_handler_class(self.state))
        with running(server):
            # 1. Bootstrap code exchanges once and rejects replay
            code_token = self.state.issue_admin_bootstrap_code()
            st1, body1 = self.request(server, '/api/admin/bootstrap', json.dumps({'code': code_token}))
            self.assertEqual(st1, 200)
            self.assertEqual(json.loads(body1)['admin_token'], 'admin-test-only')
            st2, _ = self.request(server, '/api/admin/bootstrap', json.dumps({'code': code_token}))
            self.assertEqual(st2, 401)

            # 2. Cross-port localhost origin is rejected on admin endpoints, allowed on /v1 without X-Admin-Token
            st_cross, _ = self.request(
                server, '/api/admin/state',
                headers={'X-Admin-Token': 'admin-test-only', 'Origin': 'http://127.0.0.1:3000'},
            )
            self.assertEqual(st_cross, 403)
            st_same, _ = self.request(
                server, '/api/admin/state',
                headers={'X-Admin-Token': 'admin-test-only', 'Origin': f'http://127.0.0.1:{server.server_port}'},
            )
            self.assertEqual(st_same, 200)

            # 3. Sec-Fetch-Site: cross-site is rejected on API routes
            st_sfs, _ = self.request(
                server, '/api/admin/state',
                headers={'X-Admin-Token': 'admin-test-only', 'Sec-Fetch-Site': 'cross-site'},
            )
            self.assertEqual(st_sfs, 403)

            # 4. Admin HTML uses CSP nonce without script-src unsafe-inline and sets Referrer-Policy
            c = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
            try:
                c.request('GET', '/')
                resp = c.getresponse()
                html = resp.read().decode('utf-8')
                csp = resp.getheader('Content-Security-Policy') or ''
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.getheader('Referrer-Policy'), 'no-referrer')
                self.assertIn("script-src 'nonce-", csp)
                self.assertNotIn("script-src 'self' 'unsafe-inline'", csp)
                self.assertIn("base-uri 'none'", csp)
                self.assertIn('<script nonce="', html)
            finally:
                c.close()

            # 5. OPTIONS on /v1/models omits X-Admin-Token and includes Vary: Origin
            c = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
            try:
                c.request('OPTIONS', '/v1/models', headers={'Origin': 'http://127.0.0.1:3000'})
                resp = c.getresponse()
                resp.read()
                self.assertEqual(resp.status, 204)
                self.assertEqual(resp.getheader('Vary'), 'Origin')
                self.assertNotIn('X-Admin-Token', resp.getheader('Access-Control-Allow-Headers') or '')
            finally:
                c.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
