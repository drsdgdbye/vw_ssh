"""Console commands for Vaultwarden-backed SSH."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from importlib.resources import files

from . import __version__
from .storage import Error, Paths, read_json, write_file, write_json


def initialize(paths, server=None, email=None, bw=None):
    from .vault import validate_config
    paths.create()
    path = paths.config / 'config.json'
    if path.exists():
        current = validate_config(read_json(path))
        requested = {'server': server.rstrip('/') if server else server, 'email': email, 'bw': bw}
        for field, value in requested.items():
            if value is not None and current[field] != value:
                raise Error(f'--{field} conflicts with {path}; existing settings preserved.')
    else:
        config = validate_config({'server': (server or input('Vault HTTPS URL: ')).rstrip('/'),
            'email': email or input('Account email: '), 'bw': bw or shutil.which('bw') or 'bw', 'scopes': {}})
        write_json(path, config, replace=False)
    for filename, content in [('connections.json', '{}\n'), ('known_hosts', '')]:
        target = paths.config / filename
        if not target.exists():
            write_file(target, content, replace=False)
    for template in files('vw_ssh').joinpath('templates').iterdir():
        target = paths.config / 'templates' / template.name
        if not target.exists():
            write_file(target, template.read_text(), replace=False)
    print('Initialized:', paths.config)
    print('Next: unlock, discover, edit connections.json and verified known_hosts, then config.')


def doctor(paths):
    checks = []
    for executable in ['ssh', 'ssh-agent', 'ssh-add']:
        found = shutil.which(executable)
        print(executable + ':', found or 'MISSING')
        checks.append(bool(found))
    if shutil.which('ssh'):
        result = subprocess.run(['ssh', '-G', '-F', '/dev/null', '-o', 'ProxyUseFdpass=yes', 'example.invalid'],
                                text=True, capture_output=True, timeout=10)
        ok = result.returncode == 0 and 'proxyusefdpass yes' in result.stdout
        print('ProxyUseFdpass:', 'PASS' if ok else 'FAIL')
        checks.append(ok)
    for label in ['config', 'state', 'data', 'runtime']:
        print(label + ':', getattr(paths, label))
    config_file = paths.config / 'config.json'
    binary = 'bw'
    if config_file.exists():
        from .vault import Vault
        binary = Vault(paths).config['bw']
        from .ssh import connections, legacy
        connections(paths)
        legacy(paths)
        print('Connection schema: PASS')
    else:
        print('Configuration: not initialized (offline recovery is still available).')
    bw = shutil.which(binary)
    print('bw:', bw or 'MISSING (only needed for online vault access)')
    checks.append(bool(bw))
    if bw:
        result = subprocess.run([bw, '--version'], capture_output=True, text=True, timeout=30)
        print('bw version:', result.stdout.strip() if result.returncode == 0 else 'FAILED')
        checks.append(result.returncode == 0)
    if not all(checks):
        raise Error('Prerequisites incomplete; see README installation instructions.')


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description='SSH keys from Vaultwarden for OpenSSH.',
        epilog='First run: init, unlock, discover, configure connections and known_hosts, then config. Sessions persist until lock.')
    parser.add_argument('--version', action='version', version=__version__)
    parser.add_argument('--home', help='Isolated application root (or VW_SSH_HOME)')
    # Parse old proxy commands so they get the regeneration instructions below.
    parser.add_argument('--profile', choices=['ssh'], help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest='action', metavar='COMMAND')
    init = sub.add_parser('init', help='Create private configuration and examples')
    init.add_argument('--server')
    init.add_argument('--email')
    init.add_argument('--bw')
    sub.add_parser('login')
    sub.add_parser('unlock', help='Log in or unlock until explicit lock')
    sub.add_parser('lock', help='Clear the local session and managed keys')
    sub.add_parser('sync', help='Refresh the vault cache')
    sub.add_parser('doctor', help='Check prerequisites and show paths')
    sub.add_parser('config', help='Refresh public keys and generate SSH configuration')
    sub.add_parser('status', help='Show local session and loaded keys')
    discover = sub.add_parser('discover', help='List SSH key IDs and fingerprints')
    discover.add_argument('--scopes', action='store_true')
    load = sub.add_parser('load', help='Preload a key by alias or --legacy')
    target = load.add_mutually_exclusive_group(required=True)
    target.add_argument('alias', nargs='?')
    target.add_argument('--legacy', action='store_true')
    proxy = sub.add_parser('proxy')
    proxy.add_argument('alias')
    proxy.add_argument('revision', nargs='?')
    backup = sub.add_parser('backup', help='Create a verified encrypted archive')
    backup.add_argument('--output')
    recovery = sub.add_parser('recover', help='Load archived keys offline for 12 hours')
    recovery.add_argument('file')
    recovery.add_argument('--legacy-file', help='Separate legacy-identity.json for incomplete v1 archives')
    mode = recovery.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='Verify only, without loading keys')
    mode.add_argument('--restore', action='store_true', help='Also restore configuration in a fresh --home')
    args = parser.parse_args(argv)
    if args.home:
        os.environ['VW_SSH_HOME'] = str(Path(args.home).expanduser().resolve())
    paths = Paths()
    if args.action is None:
        parser.print_help()
    elif args.action == 'init':
        initialize(paths, args.server, args.email, args.bw)
    elif args.action == 'doctor':
        doctor(paths)
    elif args.action in {'backup', 'recover'}:
        from . import recovery
        if args.action == 'backup':
            recovery.backup(paths, args.output)
        else:
            recovery.recover(paths, args.file, check=args.check, restore=args.restore, legacy_file=args.legacy_file)
    elif args.action in {'login', 'unlock', 'discover', 'sync'}:
        from .vault import Vault
        vault = Vault(paths)
        if args.action in {'login', 'unlock'}:
            from .ssh import agent_lock
            with agent_lock(paths):
                vault.authenticate()
        elif args.action == 'discover':
            print(json.dumps(vault.discover(scopes=args.scopes), indent=2))
        else:
            vault.check()
            vault.run(['sync'])
            print('Encrypted CLI cache synchronized.')
    else:
        from . import ssh
        if args.action == 'config':
            ssh.generate_config(paths)
        elif args.action == 'status':
            ssh.status(paths)
        elif args.action == 'lock':
            ssh.lock(paths)
        else:
            if args.action == 'load' and args.legacy:
                connection = ssh.legacy(paths)
                if connection is None:
                    raise Error('No legacy-identity.json configured.')
            else:
                connection = ssh.connections(paths).get(args.alias)
                if connection is None:
                    raise Error('Unknown connection alias.')
            if args.action == 'proxy':
                if args.revision != ssh.revision(connection):
                    raise Error('Outdated SSH configuration; run vw-ssh config.')
                ssh.proxy(paths, connection)
            else:
                ssh.ensure(paths, connection)
                print((args.alias or 'legacy identity') + ': loaded')


def entrypoint():
    try:
        main()
    except (Error, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print('vw-ssh: ' + (str(exc) if isinstance(exc, Error) else 'Operation failed; details suppressed. Run doctor.'), file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        raise SystemExit(130)


if __name__ == '__main__':
    entrypoint()
