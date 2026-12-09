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
    d = dict(id=cid, name=cid, base_url='https://upstream.example/v1', api_key=FAKE,
             model='offline', priority=1, daily_limit=0, rpm_limit=0, enabled=True,
             use_proxy=False, proxy_url='', extra_headers={})
    d.update(kwargs)
    return d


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
        self.assertEqual(defaults['request_timeout'], 30)
        self.assertEqual(defaults['routing_mode'], 'priority')
        self.assertTrue(defaults['auto_retest_cooldown'])
        self.assertTrue(defaults['encrypt_keys_dpapi'])
        self.assertTrue(defaults['enable_context_guard'])
        self.assertTrue(defaults['strip_reasoning_effort'])
        self.assertTrue(defaults['disable_thinking'])
        self.assertTrue(defaults['prevent_bilingual_leak'])
        self.assertTrue(defaults['enable_local_log_file'])
        self.assertEqual(defaults['log_retention_days'], 7)
        nv_models = {m for _, m, _, _, _ in g.NVIDIA_FREE_BUNDLE}
        self.assertNotIn('nvidia/nemotron-3-nano-omni-30b-a3b-reasoning', nv_models)
        self.assertNotIn('mistralai/mistral-large-4-1t-a52b', nv_models)
        self.assertNotIn('thinkingmachines/inkling-2-small', nv_models)
        by_model = {c['model']: c for c in defaults['channels']}
        self.assertEqual(by_model['gemini-4-hydrogen']['priority'], 1)
        self.assertEqual(by_model['gemini-3.8-flash']['priority'], 1)
        self.assertEqual(by_model['gemini-3.5-flash-lite']['priority'], 1)
        self.assertEqual(by_model['gemini-3.1-flash-lite']['priority'], 1)
        self.assertEqual(by_model['nvidia/nemotron-3-ultra-550b-a55b']['priority'], 2)
        self.assertEqual(by_model['nvidia/nemotron-3.5-super-vl-120b-a12b']['priority'], 2)
        self.assertEqual(by_model['command-a-plus-05-2026']['priority'], 2)
        self.assertFalse(by_model['openrouter/free']['enabled'])
        self.assertEqual(by_model['openrouter/free']['priority'], 4)
        bundle_map = {m: p for _, m, p, _, _ in g.GOOGLE_FREE_BUNDLE}
        self.assertEqual(bundle_map['gemini-4-hydrogen'], 1)
        self.assertEqual(bundle_map['gemini-3.8-flash'], 1)
        self.assertEqual(bundle_map['gemini-3.5-flash-lite'], 1)
        self.assertEqual(bundle_map['gemini-3.1-flash-lite'], 1)
        self.assertEqual(bundle_map['gemini-2.5-flash-lite'], 3)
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
        self.assertEqual(len(self.state.config['channels']), 3)
        self.assertEqual(len(self.state.config['channels']), len(g.NVIDIA_FREE_BUNDLE))
        by_m = {c['model']: c for c in self.state.config['channels']}
        self.assertEqual(by_m['nvidia/nemotron-3-ultra-550b-a55b']['priority'], 2)
        self.assertEqual(by_m['nvidia/nemotron-3.5-super-vl-120b-a12b']['priority'], 2)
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

    def test_v153_disable_thinking_injection_and_422_fallback(self):
        # 1. NVIDIA NIM gets chat_template_kwargs.enable_thinking=False; Google/Cohere/Cloudflare do not
        nv_out, _ = g.clean_openai_payload(
            {'model': 'auto', 'messages': [{'role': 'user', 'content': 'Hola'}]},
            'nvidia/nemotron-3.5-super-vl-120b-a12b',
            0,
            disable_thinking=True,
            channel_base_url='https://integrate.api.nvidia.com/v1',
        )
        self.assertEqual(nv_out.get('chat_template_kwargs'), {'enable_thinking': False})

        for base_url, model in (
            ('https://generativelanguage.googleapis.com/v1beta/openai', 'gemini-3.8-flash'),
            ('https://api.cohere.ai/compatibility/v1', 'command-a-plus-05-2026'),
            ('https://api.cloudflare.com/client/v4/accounts/abc123/ai/v1', '@cf/meta/llama-3.3-70b-instruct-fp8-fast'),
        ):
            other_out, _ = g.clean_openai_payload(
                {'model': 'auto', 'messages': [{'role': 'user', 'content': 'Hi'}]},
                model,
                0,
                disable_thinking=True,
                channel_base_url=base_url,
            )
            self.assertNotIn('chat_template_kwargs', other_out)

        # 2. If an NVIDIA endpoint rejects chat_template_kwargs with 422, gateway auto-retries cleanly without it
        self.state.config['channels'][0]['base_url'] = 'https://integrate.api.nvidia.com/v1'
        self.state.config['channels'][0]['model'] = 'nvidia/nemotron-3.5-super-vl-120b-a12b'
        seen = []
        class FakeResp:
            def read(self, n=-1):
                return b'{"choices":[{"message":{"role":"assistant","content":"Bonjour!"}}]}'
            def close(self):
                pass
        def fake_upstream(ch, payload, timeout, proxy):
            seen.append(dict(payload))
            if 'chat_template_kwargs' in payload:
                return 422, {}, 'extra_forbidden: chat_template_kwargs is not supported', 0
            return 200, {'content-type': 'application/json'}, FakeResp(), 0

        server = g.ThreadingHTTPServer(('127.0.0.1', 0), g.make_handler_class(self.state))
        with running(server), mock.patch.object(g, 'open_upstream_request', side_effect=fake_upstream):
            code, body = self.request(
                server,
                '/v1/chat/completions',
                json.dumps({'model': 'ch_test', 'messages': [{'role': 'user', 'content': 'Bonjour'}]}),
                {'Authorization': 'Bearer gateway-test-only'},
            )
        self.assertEqual(code, 200)
        self.assertEqual(len(seen), 2)
        self.assertIn('chat_template_kwargs', seen[0])
        self.assertNotIn('chat_template_kwargs', seen[1])
        self.assertEqual(json.loads(body)['choices'][0]['message']['content'], 'Bonjour!')

    def test_v153_nonstream_thinking_cot_loop_and_test_channel_guard(self):
        # Unit checks for strip_thinking_from_text
        self.assertEqual(g.strip_thinking_from_text('<think>hidden</think>Final answer'), ('Final answer', True))
        self.assertEqual(g.strip_thinking_from_text('pre-filled thought</think>\nFinal answer'), ('Final answer', True))
        self.assertEqual(g.strip_thinking_from_text('<think>truncated without close'), ('', True))

        # Untagged CoT leak & repetition loop (matching real NVIDIA failure pattern)
        cot_leak = (
            'The user says "Niunge". This is Swahili, likely meaning "Add me" or "Add me to the group". '
            'We need to follow the flow. According to the flow, we should ask about network. '
            "Let's craft a response: Hakika!"
        )
        self.assertTrue(g.looks_like_untagged_cot_leak(cot_leak))
        self.assertFalse(g.looks_like_untagged_cot_leak('Hello! Thank you for messaging us. Would you like to join the evening session at 8 PM? Please let us know if your internet connection is stable.'))

        loop_text = 'Actually the flow says: "Do you have enough internet? A: Yes, B: No, C: Maybe". ' * 8
        self.assertTrue(g.looks_like_repetition_loop(loop_text, finish_reason='length'))
        self.assertFalse(g.looks_like_repetition_loop('Welcome! Please reply with option A, B, or C so we can help you join the right group.'))

        # End-to-end failover: ch1 leaks CoT, ch2 leaks reasoning_content only, ch3 succeeds cleanly
        ch1 = dict(channel(), id='ch_nv1', name='NVIDIA 1', priority=1)
        ch2 = dict(channel(), id='ch_nv2', name='NVIDIA 2', priority=1)
        ch3 = dict(channel(), id='ch_backup', name='Google Backup', priority=2)
        self.state.config['channels'] = [ch1, ch2, ch3]

        class JsonResp:
            def __init__(self, obj):
                self._b = json.dumps(obj, ensure_ascii=False).encode('utf-8')
            def read(self, n=-1):
                return self._b
            def close(self):
                pass

        def fake_upstream(ch, payload, timeout, proxy):
            if ch['id'] == 'ch_nv1':
                return 200, {'content-type': 'application/json'}, JsonResp({
                    'choices': [{'message': {'role': 'assistant', 'content': cot_leak}, 'finish_reason': 'length'}]
                }), 0
            if ch['id'] == 'ch_nv2':
                return 200, {'content-type': 'application/json'}, JsonResp({
                    'choices': [{'message': {'role': 'assistant', 'content': '', 'reasoning_content': 'still thinking...'}, 'finish_reason': 'length'}]
                }), 0
            return 200, {'content-type': 'application/json'}, JsonResp({
                'choices': [{'message': {'role': 'assistant', 'content': '<think>brief</think>Karibu sana!', 'reasoning_content': 'hidden'}}]
            }), 0

        server = g.ThreadingHTTPServer(('127.0.0.1', 0), g.make_handler_class(self.state))
        with running(server), mock.patch.object(g, 'open_upstream_request', side_effect=fake_upstream):
            code, body = self.request(
                server,
                '/v1/chat/completions',
                json.dumps({'model': 'auto', 'messages': [{'role': 'user', 'content': 'Niunge'}]}),
                {'Authorization': 'Bearer gateway-test-only'},
            )
        self.assertEqual(code, 200)
        msg = json.loads(body)['choices'][0]['message']
        self.assertEqual(msg['content'], 'Karibu sana!')
        self.assertNotIn('reasoning_content', msg)

        # test_single_channel must warn/fail when model only returns reasoning_content without content
        def only_reasoning_upstream(ch, payload, timeout, proxy):
            return 200, {'content-type': 'application/json'}, JsonResp({
                'choices': [{'message': {'role': 'assistant', 'content': '', 'reasoning_content': 'thinking only'}}]
            }), 0
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')), mock.patch.object(g, 'open_upstream_request', side_effect=only_reasoning_upstream):
            res = g.test_single_channel(self.state, 'ch_backup')
        self.assertFalse(res['ok'])
        self.assertIn('思考', res['message'])

    def test_v153_streaming_sse_thinking_filter_and_failover(self):
        ch1 = dict(channel(), id='ch_stream_bad', name='Stream Thinking Only', priority=1)
        ch2 = dict(channel(), id='ch_stream_ok', name='Stream Clean', priority=2)
        self.state.config['channels'] = [ch1, ch2]

        class ChunkResp:
            def __init__(self, chunks):
                self._it = iter(chunks)
            def read(self, n=-1):
                return next(self._it, b'')
            def close(self):
                pass

        bad_chunks = [
            b'data: {"choices":[{"delta":{"role":"assistant","reasoning_content":"The user said hi"}}]}\n\n',
            b'data: {"choices":[{"delta":{"content":"<think>infinite thinking loop"}}]}\n\n',
            b'data: {"choices":[{"delta":{},"finish_reason":"length"}]}\n\n',
            b'data: [DONE]\n\n',
        ]
        ok_chunks = [
            b'data: {"choices":[{"delta":{"role":"assistant","reasoning_content":"secret"}}]}\n\n',
            b'data: {"choices":[{"delta":{"content":"<thi"}}]}\n\n',
            b'data: {"choices":[{"delta":{"content":"nk>internal thought</thi"}}]}\n\n',
            b'data: {"choices":[{"delta":{"content":"nk>Hola "}}]}\n\n',
            b'data: {"choices":[{"delta":{"content":"amigo!"}}]}\n\n',
            b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n',
            b'data: [DONE]\n\n',
        ]

        def fake_upstream(ch, payload, timeout, proxy):
            if ch['id'] == 'ch_stream_bad':
                return 200, {'content-type': 'text/event-stream'}, ChunkResp(bad_chunks), 0
            return 200, {'content-type': 'text/event-stream'}, ChunkResp(ok_chunks), 0

        server = g.ThreadingHTTPServer(('127.0.0.1', 0), g.make_handler_class(self.state))
        with running(server), mock.patch.object(g, 'open_upstream_request', side_effect=fake_upstream):
            code, body = self.request(
                server,
                '/v1/chat/completions',
                json.dumps({'model': 'auto', 'stream': True, 'messages': [{'role': 'user', 'content': 'Hola'}]}),
                {'Authorization': 'Bearer gateway-test-only'},
            )
        self.assertEqual(code, 200)
        text = body.decode('utf-8')
        self.assertNotIn('reasoning_content', text)
        self.assertNotIn('internal thought', text)
        self.assertNotIn('<think>', text)
        self.assertIn('Hola ', text)
        self.assertIn('amigo!', text)
        self.assertIn('[DONE]', text)

    def test_v153_global_multilingual_bilingual_leak_guard(self):
        # 1. CJK allowance detection across global languages
        self.assertTrue(g.conversation_allows_cjk([{'role': 'user', 'content': '你好，我想进群'}]))
        self.assertTrue(g.conversation_allows_cjk([{'role': 'user', 'content': 'こんにちは、参加したいです'}]))
        self.assertTrue(g.conversation_allows_cjk([{'role': 'user', 'content': 'How do you say thank you in Chinese?'}]))
        for global_msg in (
            'Hola, quiero unirme al grupo',
            'Bonjour, je souhaite rejoindre',
            'أريد الانضمام إلى المجموعة',
            'Niunge kwenye kundi',
            'Hello, please add me',
            'Halo, saya ingin bergabung',
            'Привет, добавь меня',
        ):
            self.assertFalse(g.conversation_allows_cjk([{'role': 'user', 'content': global_msg}]), f'Should disallow CJK leak for: {global_msg}')

        # 2. Non-CJK failover: ch1 leaks Chinese translation to Spanish user -> ch2 returns pure Spanish
        ch1 = dict(channel(), id='ch_mix', name='Leaky Model', priority=1)
        ch2 = dict(channel(), id='ch_pure', name='Pure Model', priority=2)
        self.state.config['channels'] = [ch1, ch2]

        class JsonResp:
            def __init__(self, content):
                self._b = json.dumps({'choices': [{'message': {'role': 'assistant', 'content': content}}]}, ensure_ascii=False).encode('utf-8')
            def read(self, n=-1):
                return self._b
            def close(self):
                pass

        def fake_es(ch, payload, timeout, proxy):
            if ch['id'] == 'ch_mix':
                return 200, {'content-type': 'application/json'}, JsonResp('¡Claro! ¿Tienes buen internet?（当然！你的网络好吗？）'), 0
            return 200, {'content-type': 'application/json'}, JsonResp('¡Claro! ¿Tienes buen internet?'), 0

        server = g.ThreadingHTTPServer(('127.0.0.1', 0), g.make_handler_class(self.state))
        with running(server):
            with mock.patch.object(g, 'open_upstream_request', side_effect=fake_es):
                code, body = self.request(
                    server,
                    '/v1/chat/completions',
                    json.dumps({'model': 'auto', 'messages': [{'role': 'user', 'content': 'Hola, quiero unirme'}]}),
                    {'Authorization': 'Bearer gateway-test-only'},
                )
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)['choices'][0]['message']['content'], '¡Claro! ¿Tienes buen internet?')

            # 3. Single surviving channel with separable Chinese note -> stripped cleanly as fallback
            self.state.config['channels'] = [ch1]
            self.state.reset_cooldowns()
            def fake_only_strip(ch, payload, timeout, proxy):
                return 200, {'content-type': 'application/json'}, JsonResp('好的，按流程回复：\n\nBonjour ! Avez-vous une bonne connexion internet ?（中文翻译：你好，你的网络好吗？）'), 0
            with mock.patch.object(g, 'open_upstream_request', side_effect=fake_only_strip):
                code_fb, body_fb = self.request(
                    server,
                    '/v1/chat/completions',
                    json.dumps({'model': 'auto', 'messages': [{'role': 'user', 'content': 'Bonjour'}]}),
                    {'Authorization': 'Bearer gateway-test-only'},
                )
            self.assertEqual(code_fb, 200)
            self.assertEqual(json.loads(body_fb)['choices'][0]['message']['content'], 'Bonjour ! Avez-vous une bonne connexion internet ?')

            # 4. Pure Chinese sent to Arabic customer with no backup -> blocked with 502 (never sent to user!)
            self.state.reset_cooldowns()
            def fake_pure_cn(ch, payload, timeout, proxy):
                return 200, {'content-type': 'application/json'}, JsonResp('好的，请问你的网络怎么样？'), 0
            with mock.patch.object(g, 'open_upstream_request', side_effect=fake_pure_cn):
                code_blk, _ = self.request(
                    server,
                    '/v1/chat/completions',
                    json.dumps({'model': 'auto', 'messages': [{'role': 'user', 'content': 'أريد الانضمام'}]}),
                    {'Authorization': 'Bearer gateway-test-only'},
                )
            self.assertEqual(code_blk, 502)

            # 5. Chinese & Japanese conversations are NOT affected
            self.state.reset_cooldowns()
            with mock.patch.object(g, 'open_upstream_request', side_effect=fake_pure_cn):
                code_cn, body_cn = self.request(
                    server,
                    '/v1/chat/completions',
                    json.dumps({'model': 'auto', 'messages': [{'role': 'user', 'content': '你好，我想进群'}]}),
                    {'Authorization': 'Bearer gateway-test-only'},
                )
            self.assertEqual(code_cn, 200)
            self.assertEqual(json.loads(body_cn)['choices'][0]['message']['content'], '好的，请问你的网络怎么样？')

    def test_v153_local_log_persistence_retention_export_and_clear(self):
        # 1. Persists redacted logs to local gateway_logs.jsonl and reloads across restarts
        self.state.add_log('error', '测试持久化日志', channel_name='NVIDIA', detail=f'failed with secret {FAKE}')
        log_file = pathlib.Path(self.state.log_path)
        self.assertTrue(log_file.is_file())
        raw_disk = log_file.read_text(encoding='utf-8')
        self.assertIn('测试持久化日志', raw_disk)
        self.assertNotIn(FAKE, raw_disk)

        # Inject an expired entry older than 7 days to verify retention pruning on reload
        old_entry = {'timestamp': '2020-01-01 00:00:00', 'time': '00:00:00', 'level': 'info', 'event': '过期日志', 'channel': '', 'model': '', 'status': 0, 'latency_ms': 0, 'detail': ''}
        log_file.write_text(json.dumps(old_entry, ensure_ascii=False) + '\n' + raw_disk, encoding='utf-8')

        reloaded = g.GatewayState(self.state.config_path, self.state.usage_path)
        events = [item['event'] for item in reloaded.logs]
        self.assertIn('测试持久化日志', events)
        self.assertNotIn('过期日志', events)

        # 2. Export & Clear via Admin HTTP endpoints (with auth enforcement)
        tok = reloaded.config['admin_token']
        server = g.ThreadingHTTPServer(('127.0.0.1', 0), g.make_handler_class(reloaded))
        with running(server):
            st_unauth, _ = self.request(server, '/api/admin/logs/export')
            self.assertEqual(st_unauth, 401)
            st_exp, exp_body = self.request(server, '/api/admin/logs/export', headers={'X-Admin-Token': tok})
            self.assertEqual(st_exp, 200)
            self.assertIn('测试持久化日志', exp_body.decode('utf-8'))
            self.assertNotIn(FAKE, exp_body.decode('utf-8'))

            st_clr, clr_body = self.request(server, '/api/admin/logs/clear', '{}', {'X-Admin-Token': tok})
            self.assertEqual(st_clr, 200)
            self.assertTrue(json.loads(clr_body)['ok'])
            self.assertEqual(len(reloaded.logs), 0)
            self.assertFalse(log_file.exists())

            # 3. Turning off enable_local_log_file prevents writing new disk file
            st_set, _ = self.request(
                server,
                '/api/admin/settings',
                json.dumps({'enable_local_log_file': False, 'disable_thinking': False, 'prevent_bilingual_leak': False, 'log_retention_days': 14}),
                {'X-Admin-Token': tok},
            )
            self.assertEqual(st_set, 200)
            reloaded.add_log('info', '仅内存日志')
            self.assertFalse(log_file.exists())

        # 4. Settings export/import roundtrip includes all v1.5.3 switches
        bundle = reloaded.export_config_bundle(include_keys=False)
        for k, v in (('disable_thinking', False), ('prevent_bilingual_leak', False), ('enable_local_log_file', False), ('log_retention_days', 14)):
            self.assertEqual(bundle['settings'][k], v)
        reloaded.update_settings({'disable_thinking': True, 'prevent_bilingual_leak': True, 'enable_local_log_file': True, 'log_retention_days': 7})
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            self.assertTrue(reloaded.import_config_bundle(bundle, mode='merge', import_settings=True)[0])
        self.assertFalse(reloaded.config['disable_thinking'])
        self.assertFalse(reloaded.config['prevent_bilingual_leak'])
        self.assertFalse(reloaded.config['enable_local_log_file'])
        self.assertEqual(reloaded.config['log_retention_days'], 14)

    def test_v160_timeout_escalation_latency_priority_and_balanced_routing(self):
        # 1. Timeout failures escalate cooldown: 120s -> 300s -> 1800s and mark retest_needed
        self.state.record_failure('ch_test', 'Slow Model', 'slow-m', 0, 'The read operation timed out', 30000)
        st = self.state._ensure_stat('ch_test')
        self.assertTrue(st['retest_needed'])
        cd1 = st['cooldown_until'] - time.time()
        self.assertGreater(cd1, 100)
        self.assertLessEqual(cd1, 125)

        self.state.record_failure('ch_test', 'Slow Model', 'slow-m', 0, 'The read operation timed out', 30000)
        cd2 = st['cooldown_until'] - time.time()
        self.assertGreater(cd2, 280)
        self.assertLessEqual(cd2, 305)

        self.state.record_failure('ch_test', 'Slow Model', 'slow-m', 0, 'The read operation timed out', 30000)
        cd3 = st['cooldown_until'] - time.time()
        self.assertGreater(cd3, 1750)
        self.assertIn('30m', st['cooldown_reason'])

        # 2. Priority mode puts fast healthy peer ahead of slow (>15s) peer in same priority tier
        fast_ch = channel('ch_fast', priority=1)
        slow_ch = channel('ch_slow', priority=1)
        self.state.config['channels'] = [slow_ch, fast_ch]
        self.state.config['routing_mode'] = 'priority'
        self.state.record_success('ch_slow', 'Slow', 'm', 28000)
        self.state.record_success('ch_fast', 'Fast', 'm', 2500)
        picked, meta = self.state.pick_candidate_channels('auto')
        self.assertEqual(meta.get('routing_mode'), 'priority')
        self.assertEqual([c['id'] for c in picked], ['ch_fast', 'ch_slow'])

        # 3. Balanced mode (SWRR) strongly favors healthy fast P1 over slow P2
        p1_fast = channel('ch_p1', priority=1)
        p2_slow = channel('ch_p2', priority=2)
        self.state.config['channels'] = [p1_fast, p2_slow]
        self.state.config['routing_mode'] = 'balanced'
        self.state.record_success('ch_p1', 'P1', 'm', 2200)
        self.state.record_success('ch_p2', 'P2', 'm', 50000)
        counts = {'ch_p1': 0, 'ch_p2': 0}
        for _ in range(20):
            cand, m = self.state.pick_candidate_channels('auto')
            self.assertEqual(m.get('routing_mode'), 'balanced')
            counts[cand[0]['id']] += 1
        self.assertGreater(counts['ch_p1'], counts['ch_p2'] * 4)

    def test_v160_cooldown_auto_retest_recovery_and_extension(self):
        ch_ok = channel('ch_recover', priority=1)
        ch_429 = channel('ch_still_429', priority=1)
        self.state.config['channels'] = [ch_ok, ch_429]
        self.state.record_failure('ch_recover', 'Recover', 'm', 429, 'rate limit', 100)
        self.state.record_failure('ch_still_429', 'Still429', 'm', 429, 'rate limit', 100)
        # Simulate cooldown expiry
        self.state._ensure_stat('ch_recover')['cooldown_until'] = time.time() - 5
        self.state._ensure_stat('ch_still_429')['cooldown_until'] = time.time() - 5

        class FakeOK:
            def read(self, n=-1):
                return b'{"choices":[{"message":{"role":"assistant","content":"OK"}}]}'
            def close(self):
                pass

        def fake_upstream(ch, payload, timeout, proxy):
            if ch['id'] == 'ch_recover':
                return 200, {'content-type': 'application/json'}, FakeOK(), 0
            return 429, {}, 'still rate limited', 0

        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')), mock.patch.object(g, 'open_upstream_request', side_effect=fake_upstream):
            n = g.run_due_cooldown_retests(self.state)
        self.assertEqual(n, 2)
        self.assertEqual(self.state._ensure_stat('ch_recover')['cooldown_until'], 0.0)
        self.assertGreater(self.state._ensure_stat('ch_still_429')['cooldown_until'], time.time())

        # Start and stop background thread cleanly
        g.start_background_retest_worker(self.state, interval_sec=60.0)
        self.assertTrue(self.state._retest_thread.is_alive())
        g.stop_background_retest_worker(self.state)
        self.state._retest_thread.join(2)
        self.assertFalse(self.state._retest_thread.is_alive())

    def test_v160_cohere_monthly_cloudflare_neurons_and_30day_history(self):
        ch_co = channel('ch_co', base_url='https://api.cohere.ai/compatibility/v1', model='command-a-plus-05-2026', priority=2)
        ch_cf = channel('ch_cf', base_url='https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/v1', model='@cf/meta/llama-3.3-70b-instruct-fp8-fast', priority=3)
        self.state.config['channels'] = [ch_co, ch_cf]

        self.assertTrue(self.state.try_reserve_dispatch_slot('ch_co')[0])
        self.state.record_success('ch_co', 'Cohere', ch_co['model'], 1200, usage={'prompt_tokens': 5000, 'completion_tokens': 200})

        self.assertTrue(self.state.try_reserve_dispatch_slot('ch_cf')[0])
        self.state.record_success('ch_cf', 'Cloudflare', ch_cf['model'], 1800, usage={'prompt_tokens': 10000, 'completion_tokens': 500})

        # Simulate midnight date rollover: daily resets, Cohere monthly persists!
        snap = self.state.get_public_config_snapshot()
        by_id = {c['id']: c for c in snap['channels']}
        self.assertEqual(by_id['ch_co']['quota']['month_requests'], 1)
        self.assertEqual(by_id['ch_co']['quota']['monthly_limit'], 1000)
        self.assertEqual(snap['metrics']['cohere_month_used'], 1)
        self.assertEqual(snap['metrics']['cohere_month_limit'], 1000)

        expected_n = g.estimate_cloudflare_neurons(ch_cf['model'], 10000, 500)
        self.assertGreater(expected_n, 300.0)
        self.assertAlmostEqual(by_id['ch_cf']['quota']['today_neurons'], round(expected_n, 1), places=1)
        self.assertEqual(by_id['ch_cf']['quota']['daily_neurons_limit'], 10000)
        self.assertEqual(snap['metrics']['cloudflare_neurons_limit'], 10000)

        # 30-day history tracks today's calls & prunes expired dates
        self.state.daily_usage['history']['2020-01-01'] = {'requests': 99, 'success': 99, 'failed': 0, 'prompt_tokens': 100, 'completion_tokens': 10}
        self.state.daily_usage['date'] = '2026-01-01'
        self.state._ensure_today_usage()
        self.assertNotIn('2020-01-01', self.state.daily_usage['history'])
        self.assertEqual(self.state._get_month_entry('ch_co')['requests'], 1)
        hist = self.state.get_daily_history(30)
        self.assertEqual(len(hist), 30)
        self.assertEqual(hist[-1]['requests'], 2)
        self.assertEqual(hist[-1]['success'], 2)

    def test_v160_auto_detect_and_local_batch_key_import(self):
        self.state.config['channels'] = []
        k_google = 'AIza' + 'SyOfflineUnitTestKey01'
        k_nvidia = 'nvapi-' + 'OfflineUnitTestKey02'
        k_cf = 'cfut_' + 'OfflineUnitTestKey03'
        k_groq = 'gsk_' + 'OfflineUnitTestKey04'
        k_or = 'sk-or-' + 'v1OfflineUnitTestKey05'
        k_groq2 = 'gsk_' + 'OfflineUnitTestKey99'
        raw_paste = '\n'.join([
            '备注, Key',
            '# comment line',
            f'谷歌主号, {k_google}',
            f'英伟达主号\t{k_nvidia}',
            f'CF主号, 0123456789abcdef0123456789abcdef, {k_cf}',
            f'Groq备用 | {k_groq}',
            f'OR测试, {k_or}',
            f'重复谷歌, {k_google}',
        ])
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            res = g.auto_import_keys_batch(self.state, raw_paste, expand_bundles=True, allow_network_probe=False)
        self.assertTrue(res['ok'], res)
        self.assertEqual(res['imported_keys'], 5)
        self.assertEqual(res['skipped'], 1)
        # Google (7) + NVIDIA (3) + CF (1) + Groq (1) + OpenRouter (1) = 13 channels
        self.assertEqual(len(self.state.config['channels']), 13)
        # Never echoes raw keys in response payload
        self.assertNotIn(k_google, json.dumps(res))
        # OpenRouter must default to disabled
        or_ch = [c for c in self.state.config['channels'] if 'openrouter' in c['base_url']][0]
        self.assertFalse(or_ch['enabled'])

        # Test HTTP endpoint /api/admin/channels/auto-import
        real_getaddrinfo = g.socket.getaddrinfo
        def selective_dns(host, port, *a, **kw):
            if host in ('127.0.0.1', 'localhost', '::1'):
                return real_getaddrinfo(host, port, *a, **kw)
            return addresses('8.8.8.8')
        server = g.ThreadingHTTPServer(('127.0.0.1', 0), g.make_handler_class(self.state))
        with running(server), mock.patch.object(g.socket, 'getaddrinfo', side_effect=selective_dns):
            code, body = self.request(
                server,
                '/api/admin/channels/auto-import',
                json.dumps({'text': k_groq2, 'expand_bundles': False, 'allow_network_probe': False}),
                {'X-Admin-Token': 'admin-test-only'},
            )
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(body)['ok'])

    def test_v160_dpapi_disk_encryption_and_settings_roundtrip(self):
        # Settings export/import roundtrip for new v1.6.0 fields
        ok, _ = self.state.update_settings({'routing_mode': 'balanced', 'auto_retest_cooldown': False, 'encrypt_keys_dpapi': True, 'request_timeout': 35})
        self.assertTrue(ok)
        snap = self.state.get_public_config_snapshot()
        self.assertEqual(snap['routing_mode'], 'balanced')
        self.assertFalse(snap['auto_retest_cooldown'])
        self.assertEqual(snap['request_timeout'], 35)
        bundle = self.state.export_config_bundle(include_keys=True)
        self.assertEqual(bundle['settings']['routing_mode'], 'balanced')
        self.assertFalse(bundle['settings']['auto_retest_cooldown'])
        self.assertEqual(bundle['channels'][0]['api_key'], FAKE)

        if g.dpapi_available():
            # Disk config must store encrypted enc:v1: rather than plaintext FAKE
            disk_raw = pathlib.Path(self.state.config_path).read_text(encoding='utf-8')
            self.assertNotIn(FAKE, disk_raw)
            disk_obj = json.loads(disk_raw)
            self.assertTrue(disk_obj['channels'][0]['api_key'].startswith(g.DPAPI_ENC_PREFIX))

            # Reloading from disk transparently decrypts back into memory
            reloaded = g.GatewayState(self.state.config_path, self.state.usage_path)
            self.assertEqual(reloaded.config['channels'][0]['api_key'], FAKE)
            self.assertEqual(reloaded._dpapi_decrypt_warnings, 0)

            # Corrupt/foreign enc:v1: ciphertext must NOT overwrite disk file
            disk_obj['channels'][0]['api_key'] = g.DPAPI_ENC_PREFIX + 'AAAA'
            pathlib.Path(self.state.config_path).write_text(json.dumps(disk_obj), encoding='utf-8')
            corrupt_state = g.GatewayState(self.state.config_path, self.state.usage_path)
            self.assertEqual(corrupt_state._dpapi_decrypt_warnings, 1)
            self.assertEqual(corrupt_state.config['channels'][0]['api_key'], '')
            still_disk = json.loads(pathlib.Path(self.state.config_path).read_text(encoding='utf-8'))
            self.assertEqual(still_disk['channels'][0]['api_key'], g.DPAPI_ENC_PREFIX + 'AAAA')

    def test_v161_sec01_auto_import_defaults_offline_and_caps_opt_in_probes(self):
        self.state.config['channels'] = []
        unknown_key = 'opaque-secret-' + 'not-any-known-prefix-12345'
        cohere_key = 'cohere-trial-' + 'synthetic-offline-key-67890'
        # Default call (no allow_network_probe passed) MUST NOT invoke build_opener at all!
        with mock.patch.object(g, 'build_opener', side_effect=AssertionError('must not probe by default')), \
                mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            res_unknown = g.auto_import_keys_batch(self.state, unknown_key)
            self.assertFalse(res_unknown['ok'])
            self.assertEqual(res_unknown['results'][0]['status'], 'error')
            # Local Cohere label hint works 100% offline without probing
            res_co = g.auto_import_keys_batch(self.state, f'Cohere主号, {cohere_key}')
            self.assertTrue(res_co['ok'], res_co)
            self.assertEqual(res_co['imported_keys'], 1)
            self.assertTrue(any('cohere' in c['base_url'] and c['api_key'] == cohere_key for c in self.state.config['channels']))

        # Explicit opt-in probe is capped at MAX_AUTO_IMPORT_PROBES (10)
        probe_calls = []
        class FakeProbeOpener:
            def open(self, req, timeout=None):
                probe_calls.append((req.full_url, timeout))
                raise g.urllib.error.URLError('nope')

        lines = '\n'.join(f'unknown-key-row-{i:02d}-abcdefghijklm' for i in range(15))
        with mock.patch.object(g, 'build_opener', return_value=FakeProbeOpener()), \
                mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            res_capped = g.auto_import_keys_batch(self.state, lines, allow_network_probe=True)
        # 10 unknown items * 2 probes each = 20 max network calls (remaining 5 skipped without network)
        self.assertLessEqual(len(probe_calls), g.MAX_AUTO_IMPORT_PROBES * 2)
        self.assertTrue(all(t <= g.AUTO_IMPORT_PROBE_TIMEOUT for _, t in probe_calls))
        self.assertTrue(any('已达单次主动联网探活上限' in r['message'] for r in res_capped['results']))

    def test_v161_sec02_dpapi_all_secrets_preserve_fail_closed_and_import_reject(self):
        proxy_cred = 'http://u_test:p_secret_99@127.0.0.1:7890'
        ok, msg = self.state.update_settings({'default_proxy': proxy_cred, 'encrypt_keys_dpapi': True})
        self.assertTrue(ok, msg)
        self.state.config['channels'][0]['proxy_url'] = proxy_cred
        self.state._save_config_atomic()

        if g.dpapi_available():
            disk_raw = pathlib.Path(self.state.config_path).read_text(encoding='utf-8')
            self.assertNotIn('gateway-test-only', disk_raw)
            self.assertNotIn('admin-test-only', disk_raw)
            self.assertNotIn('p_secret_99', disk_raw)
            disk_obj = json.loads(disk_raw)
            self.assertTrue(disk_obj['gateway_api_key'].startswith(g.DPAPI_ENC_PREFIX))
            self.assertTrue(disk_obj['admin_token'].startswith(g.DPAPI_ENC_PREFIX))
            self.assertTrue(disk_obj['default_proxy'].startswith(g.DPAPI_ENC_PREFIX))
            self.assertTrue(disk_obj['channels'][0]['proxy_url'].startswith(g.DPAPI_ENC_PREFIX))

            # Reload decrypts all credentials cleanly
            reloaded = g.GatewayState(self.state.config_path, self.state.usage_path)
            self.assertEqual(reloaded.config['gateway_api_key'], 'gateway-test-only')
            self.assertEqual(reloaded.config['admin_token'], 'admin-test-only')
            self.assertEqual(reloaded.config['default_proxy'], proxy_cred)
            self.assertEqual(reloaded.config['channels'][0]['proxy_url'], proxy_cred)

            # Foreign unreadable enc:v1: secrets survive subsequent unrelated settings & channel saves!
            foreign_key = g.DPAPI_ENC_PREFIX + 'Rk9SRUlHTl9LRVk='
            foreign_gw = g.DPAPI_ENC_PREFIX + 'Rk9SRUlHTl9HVw=='
            foreign_adm = g.DPAPI_ENC_PREFIX + 'Rk9SRUlHTl9BRE0='
            foreign_proxy = g.DPAPI_ENC_PREFIX + 'Rk9SRUlHTl9QUlhZ'
            disk_obj['gateway_api_key'] = foreign_gw
            disk_obj['admin_token'] = foreign_adm
            disk_obj['default_proxy'] = foreign_proxy
            disk_obj['channels'][0]['api_key'] = foreign_key
            pathlib.Path(self.state.config_path).write_text(json.dumps(disk_obj), encoding='utf-8')

            foreign_state = g.GatewayState(self.state.config_path, self.state.usage_path)
            self.assertEqual(foreign_state._dpapi_decrypt_warnings, 4)
            self.assertTrue(foreign_state._dpapi_preserve_disk_secrets)
            # Ephemeral in-memory admin_token keeps UI accessible without touching disk ciphertext
            self.assertTrue(foreign_state.config['admin_token'].startswith('adm-'))
            ok_u, _ = foreign_state.update_settings({'request_timeout': 42})
            self.assertTrue(ok_u)
            after_save = json.loads(pathlib.Path(self.state.config_path).read_text(encoding='utf-8'))
            self.assertEqual(after_save['gateway_api_key'], foreign_gw)
            self.assertEqual(after_save['admin_token'], foreign_adm)
            self.assertEqual(after_save['default_proxy'], foreign_proxy)
            self.assertEqual(after_save['channels'][0]['api_key'], foreign_key)
            self.assertEqual(after_save['request_timeout'], 42)

            # Fail-closed: if DPAPI encryption raises OSError, save aborts and NEVER writes plaintext
            before_bytes = pathlib.Path(self.state.config_path).read_bytes()
            plain_canary = 'plain-secret-must-never-hit-disk-7788'
            with mock.patch.object(g, 'dpapi_encrypt_secret', side_effect=OSError('dpapi broken')), \
                    mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
                ok_fail, err_fail = self.state.upsert_channel({
                    'name': 'FailClosedCh',
                    'base_url': 'https://api.example.test/v1',
                    'model': 'm-1',
                    'api_key': plain_canary,
                })
            self.assertFalse(ok_fail)
            self.assertIn('明文', err_fail)
            after_text = pathlib.Path(self.state.config_path).read_text(encoding='utf-8')
            self.assertNotIn(plain_canary, after_text)
            self.assertEqual(pathlib.Path(self.state.config_path).read_bytes(), before_bytes)

        # Importing undecryptable enc:v1: bundle must be rejected (never stored or sent as Bearer)
        bad_bundle = {
            'channels': [{
                'name': 'EncryptedImport',
                'base_url': 'https://api.example.test/v1',
                'model': 'm-1',
                'api_key': g.DPAPI_ENC_PREFIX + 'Q0lQSEVSVEVYVA==',
            }]
        }
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            ok_imp, err_imp = self.state.import_config_bundle(bad_bundle, mode='merge')
        self.assertFalse(ok_imp)
        self.assertIn('enc:v1:', err_imp)

        # Defense in depth: open_upstream_request refuses enc:v1: api_key without opening network
        bad_ch = channel('ch_enc', api_key=g.DPAPI_ENC_PREFIX + 'Q0lQSEVSVEVYVA==')
        with mock.patch.object(g, 'build_opener', side_effect=AssertionError('must not send enc:v1: upstream')), \
                mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            code, _, err_body, _ = g.open_upstream_request(bad_ch, {'model': 'm', 'messages': []}, 10, '')
        self.assertEqual(code, 0)
        self.assertIn('DPAPI', err_body)

    def test_v161_sec03_sse_stream_filter_memory_bounds(self):
        # 1. Oversized single line without newline raises ValueError
        flt1 = g.SSEThinkingStreamFilter()
        with self.assertRaises(ValueError):
            flt1.feed(b'a' * (g.MAX_SSE_LINE_BYTES + 16))

        # 2. Excessive pending non-content SSE events raises ValueError
        flt2 = g.SSEThinkingStreamFilter()
        pending_evt = b'data: {"choices":[{"index":0,"delta":{"role":"assistant"}}]}\n'
        with self.assertRaises(ValueError):
            for _ in range(g.MAX_SSE_PENDING_EVENTS + 5):
                flt2.feed(pending_evt)

        # 3. Excessive pre-content thinking bytes raises ValueError
        flt3 = g.SSEThinkingStreamFilter()
        big_think = ('data: ' + json.dumps({'choices': [{'index': 0, 'delta': {'reasoning_content': 'x' * 8000}}]}) + '\n').encode('utf-8')
        with self.assertRaises(ValueError):
            for _ in range((g.MAX_SSE_PRE_CONTENT_BYTES // len(big_think)) + 5):
                flt3.feed(big_think)

    def test_v161_sec06_hardening_tags_logs_retry_quota_and_retest_auth(self):
        # 1. Control chars rejected in batch_import account_tag
        ok_g, msg_g = self.state.batch_import_google_bundle('AIza' + 'SyValidLengthTestKey1234', account_tag='bad\r\ntag')
        self.assertFalse(ok_g)
        self.assertIn('控制字符', msg_g)
        ok_n, msg_n = self.state.batch_import_nvidia_bundle('nvapi-' + 'ValidLengthTestKey1234', account_tag='bad\x00tag')
        self.assertFalse(ok_n)
        self.assertIn('控制字符', msg_n)

        # 2. get_log_file_info does not expose host absolute path
        info = self.state.get_log_file_info()
        self.assertNotIn('path', info)
        self.assertEqual(info['filename'], 'gateway_logs.jsonl')

        # 3. Bounded tail reader enforces max_bytes
        big_log = pathlib.Path(self.state.log_path)
        big_log.write_text('\n'.join(f'{{"seq":{i}}}' for i in range(200)) + '\n', encoding='utf-8')
        tail_txt = g._read_tail_text_bounded(str(big_log), max_bytes=120)
        self.assertLessEqual(len(tail_txt.encode('utf-8')), 120)
        self.assertIn('"seq":199', tail_txt)

        # 4. test_single_channel retry without chat_template_kwargs reserves dispatch slot (respects daily_limit=1)
        nv_ch = channel(
            'ch_nv_lim',
            base_url='https://integrate.api.nvidia.com/v1',
            model='nvidia/nemotron-3-ultra-550b-a55b',
            daily_limit=1,
        )
        self.state.config['channels'] = [nv_ch]
        calls = []
        def fake_nv_422(ch, payload, timeout, proxy):
            calls.append(payload)
            return 422, {}, 'unprocessable entity: chat_template_kwargs', 0

        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')), \
                mock.patch.object(g, 'open_upstream_request', side_effect=fake_nv_422):
            res_test = g.test_single_channel(self.state, 'ch_nv_lim')
        self.assertFalse(res_test['ok'])
        self.assertEqual(res_test['status'], 429)
        self.assertEqual(len(calls), 1)

        # 5. run_due_cooldown_retests re-cools 401/403 responses
        ch_auth = channel('ch_retest_401', priority=1)
        self.state.config['channels'] = [ch_auth]
        st_a = self.state._ensure_stat('ch_retest_401')
        st_a['cooldown_until'] = time.time() - 5
        st_a['retest_needed'] = True
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')), \
                mock.patch.object(g, 'open_upstream_request', return_value=(401, {}, 'unauthorized', 0)):
            n_retest = g.run_due_cooldown_retests(self.state)
        self.assertEqual(n_retest, 1)
        self.assertGreater(self.state._ensure_stat('ch_retest_401')['cooldown_until'], time.time() + 60)
        self.assertFalse(self.state._ensure_stat('ch_retest_401')['retest_needed'])

    def test_v161_sec07_admin_ui_security_hygiene(self):
        html = (pathlib.Path(__file__).resolve().parents[1] / 'admin_ui.html').read_text(encoding='utf-8')
        # Static version badge synced to APP_VERSION
        self.assertIn(f'v{g.APP_VERSION} · 仅本机 127.0.0.1', html)
        # Legacy #token= hash fallback removed
        self.assertNotIn('hash.match(/token=', html)
        # Batch key textarea disables spellcheck & autocomplete
        self.assertIn('id="autoImportText"', html)
        self.assertIn('spellcheck="false" autocomplete="off"', html)
        # Opt-in network probe checkbox present and NOT checked by default
        self.assertIn('id="autoImportProbeCheck"', html)
        self.assertNotIn('id="autoImportProbeCheck" checked', html)
        # All 401 fetch handlers clear sessionStorage
        self.assertGreaterEqual(html.count('sessionStorage.removeItem("fgw_admin_token")'), 3)

    def test_v161_auto_import_accepts_chinese_and_fullwidth_separators(self):
        self.state.config['channels'] = []
        k_g1 = 'AIza' + 'SyCnCommaUnitTest001'
        k_g2 = 'AIza' + 'SyCnStickyUnitTest02'
        k_nv = 'nvapi-' + 'CnDunhaoUnitTest03'
        k_co = 'cohere-' + 'CnColonUnitTest04'
        k_cf = 'cfut_' + 'CnMixedUnitTest05'
        k_gr = 'gsk_' + 'CnSemiUnitTest006'
        k_or = 'sk-or-' + 'v1CnPipeUnitTest07'
        raw = '\n'.join([
            '备注，密钥',
            f'谷歌主号，{k_g1}',
            f'英伟达主号、{k_nv}',
            f'Cohere主号：{k_co}',
            f'CF主号，0123456789abcdef0123456789abcdef, {k_cf}',
            f'Groq备用；{k_gr}',
            f'OR备用｜{k_or}',
            f'谷歌无逗号{k_g2}',
        ])
        with mock.patch.object(g.socket, 'getaddrinfo', return_value=addresses('8.8.8.8')):
            res = g.auto_import_keys_batch(self.state, raw, expand_bundles=False)
        self.assertTrue(res['ok'], res)
        self.assertEqual(res['imported_keys'], 7, res['results'])
        self.assertEqual(res['skipped'], 0, res['results'])
        names = [c['name'] for c in self.state.config['channels']]
        self.assertTrue(any('谷歌主号' in n for n in names), names)
        self.assertTrue(any('英伟达主号' in n for n in names), names)
        self.assertTrue(any('Cohere主号' in n for n in names), names)
        self.assertTrue(any('CF主号' in n for n in names), names)
        self.assertTrue(any('谷歌无逗号' in n for n in names), names)


if __name__ == '__main__':
    unittest.main(verbosity=2)
