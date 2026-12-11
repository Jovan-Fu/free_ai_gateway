import importlib.util
import pathlib
import tempfile
import unittest
import zipfile
from unittest import mock

path=pathlib.Path(__file__).resolve().parents[1]/'scripts'/'package_release.py'
spec=importlib.util.spec_from_file_location('release_packaging',path)
pack=importlib.util.module_from_spec(spec)
spec.loader.exec_module(pack)


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=pathlib.Path(self.temp.name)
        self.name='FreeAIGateway-v1.3.2'
        self.bundle=self.root/'dist'/self.name
        (self.bundle/'_internal'/'nested').mkdir(parents=True)
        (self.bundle/(self.name+'.exe')).write_bytes(b'MZ-test-only')
        (self.bundle/'_internal'/'python.dll').write_bytes(b'fake-runtime')
        (self.bundle/'_internal'/'nested'/'admin_ui.html').write_text('UI')
        (self.bundle/'config.json').write_text('private-do-not-package')
        for name in pack.DOCUMENTS:
            (self.root/name).write_text('public document')

    def tearDown(self):
        self.temp.cleanup()

    def test_windows_zip_contains_dependencies_and_excludes_personal_config(self):
        result=pack.package_windows(self.root,'1.3.2')
        with zipfile.ZipFile(result) as archive:
            names=archive.namelist()
            self.assertIn(self.name+'/_internal/python.dll',names)
            self.assertIn(self.name+'/_internal/nested/admin_ui.html',names)
            self.assertIn(self.name+'/'+self.name+'.exe',names)
            self.assertNotIn(self.name+'/config.json',names)
            self.assertTrue(all(n.startswith(self.name+'/') for n in names))

    def test_windows_zip_rejects_private_files_in_dependencies(self):
        (self.bundle/'_internal'/'config.json').write_text('private')
        with self.assertRaises(AssertionError):
            pack.package_windows(self.root,'1.3.2')

    def test_source_zip_has_crlf_scripts_and_rejects_tracked_config(self):
        (self.root/'gateway.py').write_text('print("source")')
        (self.root/'run.bat').write_bytes(b'@echo off\npython gateway.py\n')
        with mock.patch.object(pack.subprocess,'check_output',return_value=b'gateway.py\0run.bat\0'):
            result=pack.package_source(self.root,'1.3.2')
        with zipfile.ZipFile(result) as archive:
            script=archive.read(self.name+'-Source/run.bat')
            self.assertEqual(script,b'@echo off\r\npython gateway.py\r\n')
            self.assertIn(self.name+'-Source/源码运行说明.txt',archive.namelist())
        with mock.patch.object(pack.subprocess,'check_output',return_value=b'config.json\0'):
            with self.assertRaises(AssertionError):
                pack.package_source(self.root,'1.3.2')
        for secret_file in ('.env', '.env.local', 'free_ai_gateway_backup_WITH_KEYS_20261207.json', 'Config.JSON', 'server.pem', 'usage_stats.json.tmp', 'gateway_logs.jsonl', 'free_ai_gateway_logs_20261208.jsonl'):
            with mock.patch.object(pack.subprocess,'check_output',return_value=(secret_file+'\0').encode('utf-8')):
                with self.assertRaises(AssertionError, msg=f'Expected rejection for {secret_file}'):
                    pack.package_source(self.root,'1.3.2')

    def test_source_zip_allowlist_fallback_when_git_unavailable(self):
        (self.root/'gateway.py').write_text('print("source")')
        (self.root/'run.bat').write_bytes(b'@echo off\npython gateway.py\n')
        (self.root/'config.json').write_text('secret-never-packaged')
        (self.root/'gateway_logs.jsonl').write_text('log-never-packaged')
        with mock.patch.object(pack.subprocess,'check_output',side_effect=FileNotFoundError('no git')):
            result=pack.package_source(self.root,'1.3.2')
        with zipfile.ZipFile(result) as archive:
            names=archive.namelist()
            self.assertIn(self.name+'-Source/gateway.py',names)
            self.assertIn(self.name+'-Source/run.bat',names)
            self.assertNotIn(self.name+'-Source/config.json',names)
            self.assertNotIn(self.name+'-Source/gateway_logs.jsonl',names)

    def test_macos_zip_uses_extensionless_binary_and_executable_command_launcher(self):
        (self.root/'dist'/'FreeAIGateway').write_bytes(b'\xcf\xfa\xed\xfe-macho-test')
        result=pack.package_macos(self.root,'1.6.1',platform_label='macOS-Intel')
        self.assertEqual(result.name,'FreeAIGateway-v1.6.1-macOS-Intel.zip')
        folder='FreeAIGateway-v1.6.1-macOS-Intel'
        with zipfile.ZipFile(result) as archive:
            names=archive.namelist()
            self.assertIn(f'{folder}/FreeAIGateway',names)
            self.assertIn(f'{folder}/点我启动.command',names)
            self.assertIn(f'{folder}/macOS运行说明.txt',names)
            bin_info=archive.getinfo(f'{folder}/FreeAIGateway')
            cmd_info=archive.getinfo(f'{folder}/点我启动.command')
            self.assertEqual((bin_info.external_attr >> 16) & 0o777, 0o755)
            self.assertEqual((cmd_info.external_attr >> 16) & 0o777, 0o755)
            cmd_bytes=archive.read(f'{folder}/点我启动.command')
            self.assertNotIn(b'\r\n',cmd_bytes)
            self.assertIn(b'exec "./FreeAIGateway"',cmd_bytes)

    def test_windows_zip_prefers_version_free_exe_for_auto_update(self):
        vfree=self.root/'dist'/'FreeAIGateway'
        (vfree/'_internal'/'certifi').mkdir(parents=True)
        (vfree/'FreeAIGateway.exe').write_bytes(b'MZ-v162-test')
        (vfree/'_internal'/'python.dll').write_bytes(b'fake-runtime')
        (vfree/'_internal'/'certifi'/'cacert.pem').write_text('public-mozilla-ca-bundle')
        result=pack.package_windows(self.root,'1.6.2')
        self.assertEqual(result.name,'FreeAIGateway-v1.6.2-Windows.zip')
        with zipfile.ZipFile(result) as archive:
            names=archive.namelist()
            self.assertIn('FreeAIGateway-v1.6.2/FreeAIGateway.exe',names)
            self.assertIn('FreeAIGateway-v1.6.2/_internal/python.dll',names)
            self.assertIn('FreeAIGateway-v1.6.2/_internal/certifi/cacert.pem',names)


if __name__=='__main__':
    unittest.main()
