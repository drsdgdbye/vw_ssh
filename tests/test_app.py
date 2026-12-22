from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from vw_ssh import cli, recovery, ssh, vault
from vw_ssh.storage import Error, Paths, private_dir, read_json, write_file, write_json

ITEM = '00000000-0000-4000-8000-000000000001'
OTHER = '00000000-0000-4000-8000-000000000002'
SCOPE = {'organizationId': 'organization', 'collectionId': 'collection'}


def material():
    key = Ed25519PrivateKey.generate()
    return {'privateKey': key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption()).decode(), 'publicKey': key.public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()}


class AppTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='vws tests ')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.env = patch.dict(os.environ, {'VW_SSH_HOME': str(self.root / 'home with spaces')})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.paths = Paths()
        self.paths.create()
        write_json(self.paths.config / 'config.json', {'server': 'https://vault.example.com',
            'email': 'user@example.com', 'bw': 'bw', 'scopes': {}})
        write_json(self.paths.config / 'connections.json', {})
        write_file(self.paths.config / 'known_hosts', '')
        self.key = material()
        self.c = {'host': 'server.example.com', 'user': 'deploy', 'port': 2222,
                  'keyName': 'example', 'itemId': ITEM, 'fingerprint': ssh.fingerprint(self.key['publicKey'])}
        self.vault = vault.Vault(self.paths)

    def test_init_templates_repeat_and_help(self):
        with redirect_stdout(io.StringIO()):
            cli.initialize(self.paths)
            cli.initialize(self.paths)
            cli.main([])
        self.assertEqual(read_json(self.paths.config / 'connections.json'), {})
        self.assertEqual(len(list((self.paths.config / 'templates').glob('*.json'))), 3)
        for p in self.paths.config.rglob('*'):
            self.assertEqual(p.stat().st_mode & 0o777, 0o700 if p.is_dir() else 0o600)

    def test_atomic_files_permissions_and_no_overwrite(self):
        path = self.paths.config / 'atomic.json'
        write_json(path, {'dummy': 1})
        with patch('vw_ssh.storage.os.replace', side_effect=OSError('dummy failure')):
            with self.assertRaises(OSError):
                write_json(path, {'dummy': 2})
        self.assertEqual(read_json(path), {'dummy': 1})
        with self.assertRaises(FileExistsError):
            write_json(path, {}, replace=False)
        self.assertEqual(list(self.paths.config.glob('tmp*')), [])
        path.chmod(0o644)
        with self.assertRaises(Error):
            read_json(path)
        link = self.paths.config / 'symlink'
        link.symlink_to(path)
        with self.assertRaises(Error):
            read_json(link)

    def test_conflicting_init_and_empty_status(self):
        with self.assertRaisesRegex(Error, 'conflicts'):
            cli.initialize(self.paths, email='other@example.com')
        with redirect_stdout(io.StringIO()) as output:
            ssh.status(self.paths)
        self.assertIn('Local session: absent', output.getvalue())
        self.assertIn('Connections: 0', output.getvalue())

    def test_unlock_reuses_session_and_rejects_wrong_account(self):
        self.vault.save_session('dummy')
        status = {'serverUrl': self.vault.config['server'], 'userEmail': self.vault.config['email'], 'status': 'unlocked'}
        with patch.object(self.vault, 'run', return_value=status), patch('getpass.getpass') as prompt, redirect_stdout(io.StringIO()):
            self.vault.authenticate()
            status['userEmail'] = 'another@example.com'
            with self.assertRaisesRegex(Error, 'Wrong account'):
                self.vault.authenticate()
            prompt.assert_not_called()

    def test_proxy_rejects_changed_connection_before_load(self):
        write_json(self.paths.config / 'connections.json', {'example': dict(self.c, port=22)})
        with patch.object(ssh, 'proxy') as connect, self.assertRaisesRegex(Error, 'run vw-ssh config'):
            cli.main(['proxy', 'example', ssh.revision(self.c)])
        connect.assert_not_called()

    def test_publish_never_replaces_empty_destination(self):
        stage = private_dir(self.root / 'stage')
        destination = private_dir(self.root / 'destination')
        with self.assertRaises(FileExistsError):
            recovery.publish(stage, destination)
        self.assertTrue(stage.is_dir())

    def test_server_and_scope_validation(self):
        for server in ['http://vault.example.com', 'https://user:pass@vault.example.com', 'https://vault.example.com/?secret=x']:
            with self.subTest(server=server), self.assertRaises(Error):
                vault.validate_config(dict(self.vault.config, server=server))
        self.vault.config['scopes'] = {'team': SCOPE}
        item = {'organizationId': 'organization', 'collectionIds': ['collection']}
        self.assertEqual(self.vault.area(item), 'team')
        for fields in [{'organizationId': None}, {'collectionIds': ['collection', 'other']}, {'organizationId': 'foreign'}]:
            with self.subTest(fields=fields), self.assertRaises(Error):
                self.vault.area(dict(item, **fields))

    def test_session_persists_until_removed_and_rejects_before_cli(self):
        self.vault.save_session('dummy-token')
        with patch('vw_ssh.vault.time.time', return_value=10**15):
            self.assertEqual(self.vault.token(), 'dummy-token')
        (self.paths.state / 'session.json').unlink()
        with patch.object(vault.subprocess, 'run') as run:
            with self.assertRaises(Error):
                self.vault.run(['get', 'item', ITEM])
            run.assert_not_called()

    def test_cli_environment_private_and_suppressed_error(self):
        self.vault.save_session('dummy-token')
        with patch.dict(os.environ, {'BW_SESSION': 'wrong', 'BW_CLEANEXIT': 'true'}):
            env = self.vault.environment()
            self.assertNotIn('BW_SESSION', env)
            self.assertNotIn('BW_CLEANEXIT', env)
        self.assertEqual(Path(env['NODE_COMPILE_CACHE']).stat().st_mode & 0o777, 0o700)
        with patch.object(vault.subprocess, 'run', return_value=Mock(returncode=1, stdout='secret', stderr='secret')):
            with self.assertRaises(Error) as error:
                self.vault.run(['status'])
            self.assertNotIn('secret', str(error.exception))

    def test_discover_scopes_metadata_only_and_auth_account_checks(self):
        with patch.object(self.vault, 'check'), patch.object(self.vault, 'run', side_effect=[None,
            [{'id': 'org', 'name': 'team', 'secret': 'DUMMY_SECRET'}],
            [{'id': 'collection', 'name': 'keys', 'organizationId': 'org', 'secret': 'DUMMY_SECRET'}]]):
            result = self.vault.discover(scopes=True)
        self.assertNotIn('DUMMY_SECRET', str(result))
        valid = {'serverUrl': self.vault.config['server'], 'userEmail': self.vault.config['email'], 'status': 'unlocked'}
        for fields in [{'serverUrl': 'https://other.example.com'}, {'userEmail': 'other@example.com'}, {'status': 'locked'}]:
            with patch.object(self.vault, 'run', return_value=dict(valid, **fields)), self.assertRaises(Error):
                self.vault.check()

    def test_authenticate_no_password_in_argv_or_stdout(self):
        with patch.object(self.vault, 'run', return_value={'status': 'unauthenticated'}), patch('getpass.getpass', return_value='DUMMY_PASSWORD'), \
             patch.object(vault.subprocess, 'run', return_value=Mock(returncode=0, stdout='DUMMY_TOKEN')) as run, \
             redirect_stdout(io.StringIO()) as output:
            self.vault.authenticate()
        self.assertNotIn('DUMMY_PASSWORD', str(run.call_args.args))
        self.assertNotIn('DUMMY_TOKEN', output.getvalue())
        self.assertEqual(read_json(self.paths.state / 'session.json'), {'token': 'DUMMY_TOKEN', 'expires': None})

    def test_exact_key_and_identity_validated(self):
        item = {'id': ITEM, 'type': 5, 'sshKey': self.key}
        status = {'serverUrl': self.vault.config['server'], 'userEmail': self.vault.config['email'], 'status': 'unlocked'}
        with patch.object(self.vault, 'run', side_effect=[status, item]):
            self.assertEqual(self.vault.ssh_key(self.c), self.key)
        wrong = dict(self.key, privateKey=material()['privateKey'])
        with self.assertRaises(Error):
            ssh.validate_material(wrong, self.c['fingerprint'])
        for item_id in ['search-term', '--help', '../key']:
            with self.assertRaises(Error):
                ssh.validate_connection(dict(self.c, itemId=item_id))

    def test_config_quotes_paths_port_and_no_shell_injection(self):
        write_json(self.paths.config / 'connections.json', {'example': self.c})
        write_file(self.paths.config / 'public/example.pub', self.key['publicKey'])
        with redirect_stdout(io.StringIO()):
            ssh.generate_config(self.paths)
        text = (self.paths.config / 'ssh_config').read_text()
        self.assertIn('ProxyUseFdpass yes', text)
        self.assertIn('Port 2222', text)
        self.assertIn('home with spaces', text)
        result = subprocess.run(['ssh', '-G', '-F', str(self.paths.config / 'ssh_config'), 'example'],
                                text=True, capture_output=True, check=True, timeout=10)
        self.assertIn('hostname server.example.com', result.stdout)
        self.assertIn('port 2222', result.stdout)
        for bad in [{'host': 'example\nProxyCommand bad'}, {'user': 'bad;command'}, {'keyName': '../escape'}]:
            with self.assertRaises(Error):
                ssh.validate_connection(dict(self.c, **bad))

    def test_dotted_alias_and_jump(self):
        gateway_key = material()
        gateway = dict(self.c, host='gateway.example.org', keyName='gateway', itemId=OTHER,
                       fingerprint=ssh.fingerprint(gateway_key['publicKey']))
        target = dict(self.c, jump='gate.example', host='2001:db8::1')
        data = {'git.example': target, 'gate.example': gateway}
        write_json(self.paths.config / 'connections.json', data)
        for profile, key in [(gateway, gateway_key), (target, self.key)]:
            write_file(self.paths.config / 'public' / (profile['keyName'] + '.pub'), key['publicKey'])
        with redirect_stdout(io.StringIO()):
            ssh.generate_config(self.paths)
        config = str(self.paths.config / 'ssh_config')
        for alias, fdpass in [('git.example', 'no'), ('gate.example', 'yes')]:
            result = subprocess.run(['ssh', '-G', '-F', config, alias], timeout=10,
                                    capture_output=True, text=True, check=True)
            self.assertIn('proxyusefdpass ' + fdpass, result.stdout)
            self.assertIn('proxy ' + alias + ' ' + ssh.revision(data[alias]), result.stdout)
        with patch.object(ssh, 'ensure') as ensure, patch.object(os, 'execlp', side_effect=SystemExit) as execute:
            with self.assertRaises(SystemExit):
                cli.main(['proxy', 'git.example', ssh.revision(target)])
            ensure.assert_called_once_with(unittest.mock.ANY, target)
            execute.assert_called_once_with('ssh', 'ssh', '-F', config, '-o', 'ClearAllForwardings=yes',
                                            '-W', '[2001:db8::1]:2222', 'gate.example')
        with patch.object(ssh, 'ensure', side_effect=Error('locked')), patch.object(os, 'execlp') as execute:
            with self.assertRaises(Error):
                ssh.proxy(self.paths, target)
            execute.assert_not_called()

    def test_reject_bad_aliases_and_jump_graphs_before_writes(self):
        for alias in ['.host', 'host.', 'a..b', 'a.*', 'a.\nb', '-F', 'a.b;whoami']:
            with self.subTest(alias=alias), self.assertRaises(Error):
                ssh.validate_registry({alias: self.c})
        for field in ('user', 'keyName'):
            with self.assertRaises(Error):
                ssh.validate_connection(dict(self.c, **{field: 'a.b'}))
        for data in [{'a': self.c, 'A': self.c}, {'a': dict(self.c, jump='missing')},
                     {'a': dict(self.c, jump='a')}, {'a': dict(self.c, jump='-F')},
                     {'a': dict(self.c, jump='b'), 'b': dict(self.c, jump='a')},
                     {'a': dict(self.c, jump='b'), 'b': dict(self.c, jump='c'), 'c': self.c}]:
            write_json(self.paths.config / 'connections.json', data)
            with self.assertRaises(Error):
                ssh.generate_config(self.paths)
            self.assertFalse((self.paths.config / 'ssh_config').exists())
            with self.assertRaises(Error):
                recovery.validate_payload({'connections': data, 'keys': {ITEM: self.key}, 'known_hosts': ''})

    def test_config_refreshes_rotated_public_key(self):
        public = self.paths.config / 'public/example.pub'
        write_file(public, self.key['publicKey'])
        rotated = material()
        connection = dict(self.c, fingerprint=ssh.fingerprint(rotated['publicKey']))
        write_json(self.paths.config / 'connections.json', {'example': connection})
        item = {'id': ITEM, 'type': 5, 'sshKey': self.key}
        with patch.object(vault.Vault, 'check'), patch.object(vault.Vault, 'run', return_value=item) as run, \
             redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(Error, 'fingerprint mismatch'):
                ssh.generate_config(self.paths)
            self.assertEqual(public.read_text(), self.key['publicKey'])
            run.return_value = dict(item, sshKey=rotated)
            ssh.generate_config(self.paths)
        self.assertEqual(public.read_text().strip(), rotated['publicKey'])

    def test_load_alias_and_explicit_legacy(self):
        write_json(self.paths.config / 'connections.json', {'all': self.c, 'legacy': self.c})
        identity = {k: self.c[k] for k in ('keyName', 'itemId', 'fingerprint')}
        write_json(self.paths.config / 'legacy-identity.json', identity)
        with patch.object(ssh, 'ensure') as ensure, redirect_stdout(io.StringIO()):
            cli.main(['load', 'all'])
            cli.main(['load', 'legacy'])
            cli.main(['load', '--legacy'])
            self.assertEqual([call.args[1] for call in ensure.call_args_list], [self.c, self.c, identity])

    def test_status(self):
        write_json(self.paths.config / 'connections.json', {'good': self.c, 'bad': {}, 'later': self.c})
        with patch.object(ssh, 'listing', return_value=Mock(returncode=1, stdout='')), redirect_stdout(io.StringIO()) as output:
            ssh.status(self.paths)
        self.assertIn('good unloaded', output.getvalue())
        self.assertIn('bad unavailable', output.getvalue())

    def test_lock_keeps_clearing_agents_after_timeout(self):
        self.vault.save_session('dummy-token')
        for key in ('one', 'two'):
            write_file(self.paths.runtime / (key + '.sock'), '')
        with patch.object(ssh.subprocess, 'run', side_effect=[subprocess.TimeoutExpired('ssh-add', 10),
                                                             Mock(returncode=0)]) as run:
            with self.assertRaisesRegex(Error, 'could not be cleared'):
                ssh.lock(self.paths)
        self.assertFalse((self.paths.state / 'session.json').exists())
        self.assertEqual({Path(call.kwargs['env']['SSH_AUTH_SOCK']).name for call in run.call_args_list},
                         {'one.sock', 'two.sock'})

    def test_real_agent_load_sign_and_lock_offline(self):
        try:
            with ssh.agent_lock(self.paths):
                ssh.load_material(self.paths, self.c, self.key)
            public = self.root / 'test.pub'
            public.write_text(self.key['publicKey'])
            subprocess.run(['ssh-add', '-T', str(public)], env=ssh.agent_env(self.paths, self.c),
                           capture_output=True, check=True, timeout=10)
            with patch.object(vault.Vault, 'ssh_key', side_effect=AssertionError('must remain offline')):
                ssh.ensure(self.paths, self.c)
            with redirect_stdout(io.StringIO()):
                ssh.lock(self.paths)
            self.assertIn(ssh.listing(self.paths, self.c).returncode, (1, 2))
        finally:
            self.stop_agents(self.paths)

    def test_real_rotation_and_lock_from_different_runtime(self):
        self.addCleanup(self.stop_agents, self.paths)
        rotated = material()
        connection = dict(self.c, fingerprint=ssh.fingerprint(rotated['publicKey']))
        with patch.object(vault.Vault, 'ssh_key', side_effect=[self.key, rotated]):
            ssh.ensure(self.paths, self.c)
            ssh.ensure(self.paths, connection)
        keys = ssh.listing(self.paths, connection).stdout
        self.assertIn(connection['fingerprint'], keys)
        self.assertNotIn(self.c['fingerprint'], keys)
        with patch.dict(os.environ, {'XDG_RUNTIME_DIR': str(self.root / 'other')}), redirect_stdout(io.StringIO()):
            ssh.lock(Paths())
        self.assertNotEqual(ssh.listing(self.paths, connection).returncode, 0)

    def test_lock_does_not_claim_unreachable_socket_is_clear(self):
        self.addCleanup(self.stop_agents, self.paths)
        write_file(self.paths.runtime / 'lost.sock', '')
        with patch.object(ssh.subprocess, 'run', return_value=Mock(returncode=2)), self.assertRaises(Error):
            ssh.lock(self.paths)

    def test_parallel_loads_share_one_fetch_and_lock_waits(self):
        from concurrent.futures import ThreadPoolExecutor
        self.addCleanup(self.stop_agents, self.paths)
        entered, release = threading.Event(), threading.Event()
        def fetch(connection):
            entered.set()
            self.assertTrue(release.wait(5))
            return self.key
        with patch.object(vault.Vault, 'ssh_key', side_effect=fetch) as get, ThreadPoolExecutor(2) as pool:
            first = pool.submit(ssh.ensure, self.paths, self.c)
            self.assertTrue(entered.wait(5))
            second = pool.submit(ssh.ensure, self.paths, self.c)
            release.set()
            first.result(timeout=10)
            second.result(timeout=10)
            get.assert_called_once()
            with redirect_stdout(io.StringIO()):
                with ssh.agent_lock(self.paths, 'example'):
                    pending = pool.submit(ssh.lock, self.paths)
                    self.assertFalse(pending.done())
                pending.result(timeout=10)
            self.assertNotEqual(ssh.listing(self.paths, self.c).returncode, 0)

    def stop_agents(self, paths):
        if paths.runtime.exists():
            def missing_only(function, path, exc):
                if not isinstance(exc[1], FileNotFoundError):
                    raise exc[1]
            for pid_file in paths.runtime.glob('*.pid'):
                try:
                    os.kill(int(pid_file.read_text()), signal.SIGTERM)
                except ProcessLookupError:
                    pass
            import shutil
            shutil.rmtree(paths.runtime, onerror=missing_only)

    def make_archive(self, profiles=None):
        write_json(self.paths.config / 'connections.json', profiles or {'example': self.c})
        old_key = material()
        old = {'keyName': 'old-key', 'itemId': OTHER, 'fingerprint': ssh.fingerprint(old_key['publicKey'])}
        write_json(self.paths.config / 'legacy-identity.json', old)
        with patch.object(vault.Vault, 'check'), patch.object(vault.Vault, 'run'), \
             patch.object(vault.Vault, 'ssh_key', side_effect=lambda c: self.key if c['itemId'] == ITEM else old_key), \
             patch('getpass.getpass', return_value='dummy-recovery-password'), redirect_stdout(io.StringIO()):
            archive = recovery.backup(self.paths)
        return archive

    def test_cold_recovery_clean_home_new_archive_real_agents(self):
        profiles = {'gate': self.c, 'git.example': dict(self.c, host='git.example', jump='gate')}
        archive = self.make_archive(profiles)
        with patch.dict(os.environ, {'VW_SSH_HOME': str(self.root / 'cold home')}):
            cold = Paths()
            try:
                with patch('getpass.getpass', return_value='dummy-recovery-password'), \
                     patch.object(vault.Vault, 'run', side_effect=AssertionError('offline only')), redirect_stdout(io.StringIO()):
                    recovery.recover(cold, archive, check=True)
                    self.assertFalse(cold.config.exists())
                    recovery.recover(cold, archive, restore=True)
                self.assertEqual(len(list(cold.runtime.glob('*.pid'))), 2)
                self.assertEqual(ssh.connections(cold), profiles)
                self.assertIn('Host git.example', (cold.config / 'ssh_config').read_text())
                for public in (cold.config / 'public').glob('*.pub'):
                    c = {'keyName': public.stem}
                    subprocess.run(['ssh-add', '-T', str(public)], env=ssh.agent_env(cold, c),
                                   capture_output=True, check=True, timeout=10)
                self.assertEqual(read_json(cold.config / 'config.json')['bw'], 'bw')
                with patch('getpass.getpass', return_value='dummy-recovery-password'):
                    with self.assertRaises(Error):
                        recovery.recover(cold, archive, restore=True)
                for p in cold.config.rglob('*'):
                    if p.is_file():
                        self.assertNotIn('PRIVATE KEY', p.read_text())
                with redirect_stdout(io.StringIO()):
                    ssh.lock(cold)
                self.assertTrue(all(ssh.listing(cold, {'keyName': p.stem}).returncode in (1, 2) for p in (cold.config / 'public').glob('*.pub')))
            finally:
                self.stop_agents(cold)

    def test_backup_rejects_archive_over_recovery_limit(self):
        with patch.object(recovery, 'MAX_ARCHIVE_BYTES', 256):
            with self.assertRaisesRegex(Error, 'limit'):
                self.make_archive()
        self.assertFalse((self.paths.data / 'recovery').exists())

    def test_backup_fetches_shared_key_once(self):
        write_json(self.paths.config / 'connections.json', {'a': self.c, 'b': dict(self.c, port=22)})
        with patch.object(vault.Vault, 'check'), patch.object(vault.Vault, 'run'), \
             patch.object(vault.Vault, 'ssh_key', return_value=self.key) as fetch, \
             patch('getpass.getpass', return_value='dummy-recovery-password'), redirect_stdout(io.StringIO()):
            recovery.backup(self.paths)
        fetch.assert_called_once()

    def test_recovery_wrong_password_tamper_and_v1(self):
        archive = self.make_archive()
        with patch('getpass.getpass', return_value='wrong-password'):
            with self.assertRaises(Error):
                recovery.decrypt(archive, self.paths)
        with patch('getpass.getpass', return_value='dummy-recovery-password'):
            payload, _ = recovery.decrypt(archive, self.paths)
        del payload['legacy']
        salt, nonce = os.urandom(16), os.urandom(12)
        encrypted = recovery.AESGCM(recovery.derive('dummy-recovery-password', salt)).encrypt(
            nonce, json.dumps(payload).encode(), b'vw-ssh-recovery-v1')
        old = self.root / 'v1.enc'
        write_json(old, {'format': 'vw-ssh-recovery-v1', 'salt': salt.hex(), 'nonce': nonce.hex(), 'ciphertext': encrypted.hex()})
        with patch('getpass.getpass', return_value='dummy-recovery-password'):
            self.assertEqual(len(recovery.decrypt(old, self.paths)[1]), 2)
            with patch.dict(os.environ, {'VW_SSH_HOME': str(self.root / 'v1home')}), \
                 patch.object(ssh, 'load_material'), redirect_stdout(io.StringIO()):
                cold = Paths()
                self.addCleanup(self.stop_agents, cold)
                recovery.recover(cold, old, restore=True, legacy_file=self.paths.config / 'legacy-identity.json')
                self.assertEqual(ssh.legacy(cold), ssh.legacy(self.paths))
            try:
                with patch.object(vault.Vault, 'run', side_effect=AssertionError('offline only')), redirect_stdout(io.StringIO()):
                    recovery.recover(self.paths, old)
                self.assertEqual(len(list(self.paths.runtime.glob('*.pid'))), 2)
            finally:
                self.stop_agents(self.paths)
            (self.paths.config / 'legacy-identity.json').unlink()
            with self.assertRaises(Error):
                recovery.decrypt(old, self.paths)
        envelope = read_json(archive)
        raw = bytearray.fromhex(envelope['ciphertext'])
        raw[-1] ^= 1
        envelope['ciphertext'] = raw.hex()
        write_json(archive, envelope)
        with patch('getpass.getpass', return_value='dummy-recovery-password'):
            with self.assertRaises(Error):
                recovery.decrypt(archive, self.paths)

    def test_archive_rejects_unsafe_names_before_writes(self):
        bad = dict(self.c, keyName='../escape')
        with self.assertRaises(Error):
            recovery.validate_payload({'connections': {'example': bad}, 'keys': {ITEM: self.key}, 'known_hosts': ''})

    def test_fdpass_real_openssh_and_nondefault_port(self):
        self.addCleanup(self.stop_agents, self.paths)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(10)
            connection = dict(self.c, host='127.0.0.1', port=listener.getsockname()[1])
            write_json(self.paths.config / 'connections.json', {'example': connection})
            write_file(self.paths.config / 'public/example.pub', self.key['publicKey'])
            with ssh.agent_lock(self.paths):
                ssh.load_material(self.paths, connection, self.key)
            with redirect_stdout(io.StringIO()):
                ssh.generate_config(self.paths)
            received = []
            def banner():
                try:
                    with listener.accept()[0] as conn:
                        conn.settimeout(10)
                        conn.sendall(b'SSH-2.0-vws-test\r\n')
                        received.append(conn.recv(1024))
                except OSError:
                    pass
            thread = threading.Thread(target=banner)
            thread.start()
            result = subprocess.run(['ssh', '-F', str(self.paths.config / 'ssh_config'),
                                     '-o', 'ConnectTimeout=5', 'example'], cwd=self.root,
                                    capture_output=True, timeout=15)
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
            self.assertTrue(received and received[0].startswith(b'SSH-2.0-'), result.stderr.decode())


if __name__ == '__main__':
    unittest.main()
