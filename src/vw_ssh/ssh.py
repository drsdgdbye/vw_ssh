"""Local OpenSSH agents and descriptor handoff; no SSH protocol implementation."""
import array
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import select
import socket
import subprocess
import sys
import signal
import uuid

from cryptography.hazmat.primitives import serialization

from .storage import Error, name, private_dir, read_json, write_file


def fingerprint(public):
    try:
        blob = base64.b64decode(public.split()[1], validate=True)
        return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    except (ValueError, IndexError, TypeError):
        raise Error('Invalid public SSH key.') from None


def validate_material(material, expected):
    try:
        key = serialization.load_ssh_private_key(material['privateKey'].encode(), password=None)
        public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                               serialization.PublicFormat.OpenSSH).decode()
        if public.split()[:2] != material['publicKey'].split()[:2] or fingerprint(public) != expected:
            raise Error('Private/public key or fingerprint mismatch.')
    except (ValueError, TypeError, KeyError):
        raise Error('Invalid SSH private/public key material.') from None


def port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise Error('Ports must be integers from 1 to 65535.')
    return value


def validate_alias(alias):
    if not isinstance(alias, str) or len(alias) > 253:
        raise Error('Invalid SSH alias.')
    for label in alias.split('.'):
        name(label)


def validate_connection(connection, *, identity=False):
    required = {'keyName', 'itemId', 'fingerprint'} | (set() if identity else {'host', 'user'})
    allowed = required | (set() if identity else {'port', 'forwards', 'jump'})
    if not isinstance(connection, dict) or not required <= connection.keys() or connection.keys() - allowed:
        raise Error('Invalid connection fields; use the templates.')
    name(connection['keyName'])
    try:
        if str(uuid.UUID(connection['itemId'])) != connection['itemId']:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise Error('itemId must be an exact canonical UUID, not a search string.') from None
    if not isinstance(connection['fingerprint'], str) or not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', connection['fingerprint']):
        raise Error('A SHA256 SSH fingerprint is required.')
    if not identity:
        if 'jump' in connection:
            validate_alias(connection['jump'])
        if not isinstance(connection['host'], str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.:%_-]*', connection['host']):
            raise Error('Invalid host; use a hostname, IPv4 or unbracketed IPv6 address.')
        name(connection['user'])
        port(connection.get('port', 22))
        if not isinstance(connection.get('forwards', []), list):
            raise Error('forwards must be a list.')
        for forward in connection.get('forwards', []):
            if not isinstance(forward, dict) or set(forward) != {'local', 'remote'}:
                raise Error('Invalid forward fields.')
            port(forward['local'])
            if not isinstance(forward['remote'], str) or not re.fullmatch(r'(?:[A-Za-z0-9][A-Za-z0-9._-]*|\[[0-9a-fA-F:]+\]):[0-9]+', forward['remote']):
                raise Error('Forward destination must be host:port or [IPv6]:port.')
            port(int(forward['remote'].rsplit(':', 1)[1]))
    return connection


def inventory(paths):
    data = read_json(paths.config / 'connections.json')
    if not isinstance(data, dict):
        raise Error('connections.json must map aliases to profiles.')
    return data


def validate_profile(data, alias):
    validate_alias(alias)
    connection = validate_connection(data[alias])
    if 'jump' in connection:
        gateway = data.get(connection['jump'])
        if not isinstance(gateway, dict) or 'jump' in gateway:
            raise Error('Jump must reference an existing direct profile.')
        validate_connection(gateway)
    return connection


def validate_registry(data):
    used = {}
    aliases = set()
    for alias, connection in data.items():
        validate_profile(data, alias)
        if alias.lower() in aliases:
            raise Error('SSH aliases must be unique ignoring case.')
        aliases.add(alias.lower())
        signature = connection['itemId'], connection['fingerprint']
        if connection['keyName'] in used and used[connection['keyName']] != signature:
            raise Error('Profiles sharing keyName must select the same item and fingerprint.')
        used[connection['keyName']] = signature
    return data


def connections(paths):
    return validate_registry(inventory(paths))


def legacy(paths):
    path = paths.config / 'legacy-identity.json'
    return validate_connection(read_json(path), identity=True) if path.exists() else None


def agent_env(paths, connection):
    sock = paths.runtime / (name(connection['keyName']) + '.sock')
    if len(os.fsencode(sock)) > 100:
        raise Error('SSH socket path too long; shorten keyName.')
    return dict(os.environ, SSH_AUTH_SOCK=str(sock))


@contextmanager
def agent_lock(paths, key=None):
    private_dir(paths.runtime)
    with (paths.runtime / '.lock').open('a') as handle:
        os.chmod(handle.name, 0o600)
        if key is None:
            fcntl.flock(handle, fcntl.LOCK_EX)
            yield
        else:
            fcntl.flock(handle, fcntl.LOCK_SH)
            with (paths.runtime / (name(key) + '.lock')).open('a') as local:
                fcntl.flock(local, fcntl.LOCK_EX)
                yield


def listing(paths, connection):
    return subprocess.run(['ssh-add', '-l'], env=agent_env(paths, connection),
                          text=True, capture_output=True, timeout=10)


def load_material(paths, connection, material, *, ttl=None, check=None):
    # Callers verify the key against the pinned fingerprint before changing the agent.
    env = agent_env(paths, connection)
    if check is None:
        check = listing(paths, connection)
    if check.returncode == 2:
        sock = paths.runtime / (connection['keyName'] + '.sock')
        if sock.exists():
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(2)
                try:
                    probe.connect(str(sock))
                except ConnectionRefusedError:
                    sock.unlink()
                else:
                    raise Error('Unable to query existing SSH agent.')
        result = subprocess.run(['ssh-agent', '-a', str(sock), '-s'], capture_output=True,
                                text=True, check=True, timeout=10)
        match = re.search(r'SSH_AGENT_PID=(\d+)', result.stdout)
        if not match:
            raise Error('SSH agent startup failed.')
        write_file(paths.runtime / (connection['keyName'] + '.pid'), match[1])
    elif check.returncode not in {0, 1}:
        raise Error('Unable to query managed SSH agent.')
    result = subprocess.run(['ssh-add', *(['-t', str(ttl)] if ttl is not None else []), '-'],
        input=material['privateKey'] + '\n', env=env, capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise Error('SSH key load failed; details suppressed.')
    retain_key(env, connection['fingerprint'])


def retain_key(env, expected):
    keys = subprocess.run(['ssh-add', '-L'], env=env, text=True, capture_output=True,
                          check=True, timeout=10).stdout.splitlines()
    if not any(fingerprint(key) == expected for key in keys):
        raise Error('SSH key load failed; details suppressed.')
    for key in keys:
        if fingerprint(key) != expected:
            subprocess.run(['ssh-add', '-d', '-'], env=env, input=key + '\n', text=True,
                           capture_output=True, check=True, timeout=10)


def ensure(paths, connection):
    validate_connection(connection, identity='host' not in connection)
    from .vault import Vault
    with agent_lock(paths, connection['keyName']):
        check = listing(paths, connection)
        if check.returncode == 0 and connection['fingerprint'] in check.stdout:
            if len(check.stdout.splitlines()) > 1:
                retain_key(agent_env(paths, connection), connection['fingerprint'])
            return
        material = Vault(paths).ssh_key(connection)
        load_material(paths, connection, material, check=check)


def status(paths):
    data = inventory(paths)
    print('Local session:', 'present' if (paths.state / 'session.json').is_file() else 'absent')
    results = {}
    loaded = set()
    for alias, connection in data.items():
        try:
            validate_profile(data, alias)
            key = connection['keyName']
            if key not in results:
                results[key] = listing(paths, connection)
            result = results[key]
            state = 'loaded' if result.returncode == 0 and connection['fingerprint'] in result.stdout else 'unloaded'
            if state == 'loaded':
                loaded.add(connection['fingerprint'])
            elif result.returncode == 2 and Path(agent_env(paths, connection)['SSH_AUTH_SOCK']).exists():
                state = 'unavailable'
            print(alias, state, connection['fingerprint'])
        except (Error, KeyError, TypeError, OSError, subprocess.SubprocessError):
            print(str(alias).encode('unicode_escape').decode(), 'unavailable')
    print(f'Connections: {len(data)}; loaded connection keys: {len(loaded)}')


def stop_agent(sock):
    # shortcut: clear keys only until a platform can pin and verify the process before signaling.
    if not hasattr(os, 'pidfd_open') or not Path('/proc/self/cmdline').is_file():
        return
    pid_file = sock.with_suffix('.pid')
    if not pid_file.is_file():
        return
    pid = int(pid_file.read_text())
    try:
        fd = os.pidfd_open(pid)
    except OSError:
        return
    try:
        proc = Path('/proc') / str(pid)
        if proc.stat().st_uid != os.getuid() or (proc / 'comm').read_text().strip() != 'ssh-agent':
            return
        args = (proc / 'cmdline').read_bytes().split(b'\0')
        if args == [b'ssh-agent', b'-a', os.fsencode(sock), b'-s', b'']:
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 2)[0]:
                raise TimeoutError('SSH agent shutdown timed out.')
            pid_file.unlink(missing_ok=True)
    finally:
        os.close(fd)


def lock(paths):
    from .vault import Vault
    with agent_lock(paths):
        (paths.state / 'session.json').unlink(missing_ok=True)
        failed = False
        directories = {paths.runtime}
        if sys.platform != 'darwin':
            for base in (os.environ.get('XDG_RUNTIME_DIR'), f'/run/user/{os.getuid()}'):
                if base and (Path(base) / paths.runtime.name).exists():
                    try:
                        directories.add(private_dir(Path(base) / paths.runtime.name))
                    except (Error, OSError):
                        failed = True
        for sock in (s for directory in directories for s in directory.glob('*.sock')):
            try:
                result = subprocess.run(['ssh-add', '-D'], env=dict(os.environ, SSH_AUTH_SOCK=str(sock)),
                                        capture_output=True, timeout=10)
                if result.returncode:
                    failed |= result.returncode != 2 or sock.exists()
                else:
                    stop_agent(sock)
            except (OSError, ValueError, subprocess.SubprocessError):
                failed = True
        # A recovered offline home has no CLI login to lock.
        if (paths.config / 'config.json').exists() and (paths.state / 'bw').exists():
            Vault(paths).run(['lock'], authenticated=False)
        if failed:
            raise Error('Session removed, but an SSH agent could not be cleared; inspect status.')
    print('Locked. Existing SSH connections remain open.')


def revision(connection):
    return hashlib.sha256(json.dumps(connection, sort_keys=True).encode()).hexdigest()


def config_text(paths, data):
    command = [sys.executable, '-P', '-m', 'vw_ssh.cli']
    if os.environ.get('VW_SSH_HOME'):
        command += ['--home', str(Path(os.environ['VW_SSH_HOME']).expanduser().resolve())]
    lines = ['# Generated by vw-ssh config. Edit connections.json, not this file.']
    def quote(value):
        value = str(value)
        if any(c in value for c in '\r\n\0"'):
            raise Error('Unsupported character in local path.')
        return '"' + value.replace('\\', '\\\\').replace('%', '%%') + '"'
    for alias, c in data.items():
        lines += [f'Host {alias}', f'    HostName {c["host"]}', f'    User {c["user"]}',
            f'    Port {c.get("port", 22)}', '    BatchMode yes', '    IdentitiesOnly yes',
            '    StrictHostKeyChecking yes', '    ForwardAgent no',
            f'    UserKnownHostsFile {quote(paths.config / "known_hosts")}',
            f'    IdentityFile {quote(paths.config / "public" / (c["keyName"] + ".pub"))}',
            f'    IdentityAgent {quote(agent_env(paths, c)["SSH_AUTH_SOCK"])}',
            '    ProxyCommand ' + shlex.join(command + ['proxy', alias, revision(c)]).replace('%', '%%'),
            '    ProxyUseFdpass ' + ('no' if 'jump' in c else 'yes'),
            '    ServerAliveInterval 30', '    ServerAliveCountMax 3',
            '    ControlMaster no']
        if c.get('forwards'):
            lines += ['    SessionType none', '    RequestTTY no', '    ExitOnForwardFailure yes']
            lines += [f'    LocalForward 127.0.0.1:{f["local"]} {f["remote"]}' for f in c['forwards']]
        lines.append('')
    return '\n'.join(lines) + '\n'


def generate_config(paths):
    from .vault import Vault
    data = connections(paths)
    vault = None
    for c in data.values():
        path = paths.config / 'public' / (c['keyName'] + '.pub')
        try:
            if fingerprint(path.read_text()) == c['fingerprint']:
                continue
        except (FileNotFoundError, UnicodeDecodeError, Error):
            pass
        vault = vault or Vault(paths)
        material = vault.ssh_key(c)
        write_file(path, material['publicKey'].strip() + '\n')
    write_file(paths.config / 'ssh_config', config_text(paths, data))
    print('SSH config generated. Add this global line before Host blocks in ~/.ssh/config:')
    print('Include "' + str(paths.config / 'ssh_config') + '"')


def proxy(paths, connection):
    ensure(paths, connection)
    if 'jump' in connection:
        # OpenSSH owns the stream. Never resolve the gateway through ambient Host rules.
        destination = f'[{connection["host"]}]:{connection.get("port", 22)}'
        os.execlp('ssh', 'ssh', '-F', str(paths.config / 'ssh_config'),
                  '-o', 'ClearAllForwardings=yes', '-W', destination, connection['jump'])
    with socket.create_connection((connection['host'], connection.get('port', 22)), timeout=15) as sock:
        sock.settimeout(None)
        with socket.socket(fileno=os.dup(1)) as output:
            output.sendmsg([b'\0'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [sock.fileno()]))])
