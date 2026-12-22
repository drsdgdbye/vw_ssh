```text
                                    #
 m   m m     m         mmm    mmm   # mm
 "m m" "m m m"        #   "  #   "  #"  #
  #m#   #m#m#          """m   """m  #   #
   #     # #          "mmm"  "mmm"  #   #
              """""""
```

# vw-ssh

**vw-ssh is a command-line tool for managing SSH access with keys stored in
Vaultwarden.** It connects your vault to OpenSSH so you can use familiar `ssh`,
`scp` and `rsync` commands without keeping plaintext private-key files on disk.

Use it to keep server connection profiles in one place, load keys into memory
when needed, and clear them with an explicit lock. Encrypted recovery archives
let you restore SSH access even when your vault is unavailable.

Runs on Linux and macOS with Python 3.11+.

## How it works

```text
vw-ssh -> official bw CLI -> HTTPS Vaultwarden
                     |
               private key in memory
                     v
             managed ssh-agent
                     ^
ssh ALIAS -> generated SSH config -> TCP socket handed directly to OpenSSH

encrypted recovery archive -> offline restore -> managed ssh-agent
```

OpenSSH still verifies server host keys and performs SSH encryption. The helper
hands over the connected socket with `ProxyUseFdpass`; there is no Python TCP
relay in the data path. Keys are never written as plaintext private-key files.
The CLI session is sensitive and stored privately on disk, not in shell arguments.

## Install

Install Python 3.11+ and pipx using your OS package manager. For example:

```sh
# macOS (existing Homebrew)
brew install python@3.13 pipx
pipx ensurepath

# Debian/Ubuntu with Python 3.11+ available
sudo apt install pipx openssh-client
pipx ensurepath
```

Install the wheel downloaded from [GitHub Releases](https://github.com/drsdgdbye/vw_ssh/releases/tag/v0.3.0):

```sh
pipx install ./vw_ssh-0.3.0-py3-none-any.whl
vw-ssh --help
```

Or install directly from the pinned GitHub tag:

```sh
pipx install "git+https://github.com/drsdgdbye/vw_ssh.git@v0.3.0"
```

For GitHub SSH access, use `git+ssh://git@github.com/drsdgdbye/vw_ssh.git@v0.3.0`.
Alternatively clone the repository, check out the release tag, then `pipx install .`.
Do not install an unreviewed branch with access to your vault.

Install the official **Bitwarden Password Manager CLI** (`bw`) separately:
<https://bitwarden.com/help/cli/>. It is not the Secrets Manager CLI. The tested
version for this release is 2026.10.1. For npm installations:

```sh
npm install -g @bitwarden/cli@2026.10.1
```

An official native `bw` executable also works; Node is only needed for the npm
build. OpenSSH `ssh`, `ssh-agent`, `ssh-add` and `ProxyUseFdpass`
support are required. Run `vw-ssh doctor` to inspect prerequisites. Node builds
use a private compile cache when supported by Node; native CLI builds ignore it.

## Run from a checkout without installing vw-ssh

Use a Python 3.11+ interpreter with `cryptography>=43,<47` available. Point
`PYTHONPATH` at the absolute `src` directory and replace `vw-ssh` in the examples
below with `python3 -P -m vw_ssh.cli`:

```sh
export PYTHONPATH=/absolute/path/to/vw-ssh/src
python3 -P -m vw_ssh.cli --help
```

After configuring a connection, give the agent the alias and have it run OpenSSH
on the same machine and under the same local account as the setup. Unlock the
vault yourself when needed. Set `PYTHONPATH` for the agent's OpenSSH commands too,
so the generated `ProxyCommand` can import the checkout:

```sh
PYTHONPATH=/absolute/path/to/vw-ssh/src ssh example-server
```

The same applies to `scp` and `rsync`. No MCP setup is needed.

## First run

```sh
vw-ssh init
vw-ssh unlock
vw-ssh discover
```

`init` asks for your HTTPS vault URL and email. It creates a private, isolated CLI
profile, empty connection registry and **inactive example templates**. Repeating
`init` preserves existing files. `--bw /absolute/path/to/bw` selects the CLI.
The master password and CLI-supported 2FA are entered locally in your terminal.
No GUI/desktop application is required. No master password is saved.

`unlock` signs in on first use and reuses an unlocked session. `login` is a
compatibility alias. The SSH profile remains
unlocked **until explicit `vw-ssh lock`**. Its session file survives reboot; agent
memory does not.

Global options come **before** commands:

```sh
vw-ssh --home /private/test-home init
vw-ssh --home /private/test-home status
```

`VW_SSH_HOME` is equivalent to `--home`. It isolates all persistent files and
selects a different runtime socket namespace. Never point it at another app's
configuration. `--help` works before configuration or vault access.

## Files and directories

`vw-ssh doctor` prints exact paths. Normal defaults:

| Kind | Linux | macOS |
|---|---|---|
| Configuration | `$XDG_CONFIG_HOME/vw-ssh/ssh` or `~/.config/vw-ssh/ssh` | `~/Library/Application Support/vw-ssh/config/ssh` |
| State | `$XDG_STATE_HOME/vw-ssh/ssh` or `~/.local/state/vw-ssh/ssh` | `~/Library/Application Support/vw-ssh/state/ssh` |
| Data/archives | `$XDG_DATA_HOME/vw-ssh/ssh` or `~/.local/share/vw-ssh/ssh` | `~/Library/Application Support/vw-ssh/data/ssh` |
| Runtime | private `/tmp/vws-UID-HASH` | private `/tmp/vws-UID-HASH` |

With `--home DIR`: `DIR/config/ssh`, `DIR/state/ssh`, `DIR/data/ssh`.

| File | Purpose | Created by |
|---|---|---|
| `config.json` | Server, email, CLI command, optional scopes (inside selected profile directory) | init |
| `connections.json` | Alias -> host/user/port/key reference mapping | init, then edited by user |
| `templates/*.example.json` | Examples, never active profiles | init |
| `known_hosts` | Independently verified server host keys | init, then populated by user |
| `public/KEY.pub` | Public key matching a pinned fingerprint | config or recovery |
| `ssh_config` | Machine-specific generated OpenSSH configuration | config or recovery |
| `legacy-identity.json` | Optional identity without a destination host | user |
| State `bw/` | Isolated official CLI encrypted cache and authentication state | unlock/sync |
| State `session.json` | Sensitive decryption session; 0600 | unlock |
| State `node-compile-cache/` | Compiled CLI code, not vault exports | CLI environment |
| Runtime `*.sock`, `*.pid`, `*.lock`, `.lock` | Managed agents and process coordination | load/recover |
| Data `recovery/*.json.enc` | Versioned encrypted copies | backup |

Directories are 0700 and generated files 0600. Do not commit personal runtime
files or archives. Same-Unix-user processes are not a security boundary.

## Add a new connection

1. Create an SSH-key item in your vault. For personal use a human account is fine;
   organizations and an agent account are not required. Install the **public**
   key in the destination user's `authorized_keys` using your existing trusted
   access. The utility does not change remote accounts or revoke keys.
2. `vw-ssh discover` prints only SSH item IDs, names and SHA256 fingerprints.
   Pick the exact item UUID, not a search term or a guessed name.
3. Copy the fields from `templates/connection.example.json` into
   `connections.json`. Replace every placeholder. Example structure:

```json
{
  "example-server": {
    "host": "server.example.com",
    "user": "deploy",
    "port": 22,
    "keyName": "example-key",
    "itemId": "00000000-0000-4000-8000-000000000001",
    "fingerprint": "SHA256:REPLACE_WITH_REAL_FINGERPRINT_FROM_DISCOVER"
  }
}
```

The displayed UUID and fingerprint are illustrative, not runnable credentials.
Key names and usernames accept letters/digits/underscore/hyphen, max 48
characters, starting with a letter or digit. Aliases may also join such labels
with dots (`git.example.org`), up to 253 characters in total. Aliases must be
unique ignoring case. Multiple aliases may share a `keyName` only for the same item and
fingerprint. Port defaults to 22. IPv6 hosts are unbracketed in `host`.

For an optional SSH-key allowlist, use `vw-ssh discover --scopes` to find
organization and collection IDs. Set `scopes` in `config.json` to a map such as
`{"team": {"organizationId": "ORG_ID", "collectionId": "COLLECTION_ID"}}`.
With a nonempty allowlist, keys must belong to exactly one allowed collection
in its matching organization. Leave `scopes` empty to use personal-vault keys.

4. Put **verified** host keys in the managed `known_hosts` file. A non-default
   port uses `[host]:port`. `ssh-keyscan` collects candidates; compare the
   fingerprint through an independent trusted channel before trusting them.
5. Run `vw-ssh config`. It obtains missing or stale public keys from the vault,
   checks fingerprints and generates local paths. Add the printed `Include` line in
   the **global section before any `Host` blocks** of `~/.ssh/config` (preserve a
   copy first). The utility does not edit your existing SSH configuration.
6. Check:

```sh
ssh example-server
```

After changing a connection, rerun `vw-ssh config` before connecting. For rotation,
run `discover`, update the item and fingerprint for all aliases sharing the key,
run `config`, then `load ALIAS` to replace the loaded identity. Use `lock` first
if the old identity must be removed immediately, then `unlock` before discovery.

`scp` and `rsync` using these aliases use the same keys. Never put private keys,
passwords or arbitrary `ProxyCommand` text in connection profiles.

### One SSH jump host

Add a normal direct gateway profile, e.g. `gateway`, then add `"jump": "gateway"`
to the target profile. Use the exact alias, not a command or a hostname outside
the registry. Set the target's `host` to an address reachable from the gateway.
Trust both host keys independently in the managed `known_hosts`, then rerun
`vw-ssh config`. Connect as usual: `ssh target.example.org`.

The target helper loads its identity and replaces itself with OpenSSH `-W`
using the managed `ssh_config`. The gateway uses its own direct profile and
agent. No agent forwarding is required. Gateway forwards are suppressed on
this path; target forwards still work. Missing gateways, cycles and additional
hops are rejected. Regenerate the config after changing either profile.

### Existing keys, legacy identity and tunnels

For an existing key, add it as an SSH item using a trusted vault client, verify
its public fingerprint, then follow the same steps. Source private files are
**never deleted** by this package. Establish a verified backup and test new SSH
access before deciding independently whether to remove any old files.

For a key without a destination profile, copy the legacy template into
`legacy-identity.json` and fill its item UUID/fingerprint. `vw-ssh load --legacy`
loads it. It is included in backup.
There is no global `Host *` fallback automatically installed.

For tunnels, use `templates/tunnel.example.json`. Local listeners are always
bound to `127.0.0.1`; remote targets accept `host:port` or `[IPv6]:port`. Profiles
with forwards open transport-only SSH sessions; do not bind a second tunnel to
an occupied port. Automatic reconnection is not provided.

## Daily use and locking

```sh
vw-ssh unlock
ssh example-server
vw-ssh lock
```

Keys load on demand when SSH connects. To preload a particular connection,
run `vw-ssh load ALIAS`. Loaded keys work offline without calling the vault.
`status` shows local session file presence (not server availability), the number
of connections and distinct loaded connection fingerprints, and each alias:

- `loaded`: the pinned identity is present in its agent.
- `unloaded`: it is not loaded.
- `unavailable`: invalid profile or an agent that cannot be queried.

`lock` removes the profile's session and clears **only its managed agents**.
On Linux it also stops managed agents when it can verify and pin the process.
Otherwise the empty agent may remain running. An unreachable socket is reported
as a failure, not proof that the agent is empty.
It does not close established SSH sessions/tunnels, lock the desktop vault, clear
another `--home`, or erase keys already copied elsewhere. Reboot clears agent
memory, not the persistent no-expiry SSH session. Use explicit lock.

`sync` refreshes the encrypted CLI cache when online. Ordinary SSH loading does
not require a network sync, but first login and cache updates do. Server-side
revocation cannot erase previously obtained offline keys.

## Move connections to another machine — manual procedure

The utility never transfers anything automatically.

1. Source: run `doctor`; select `connections.json`, `public/`, verified
   `known_hosts`, and optional `legacy-identity.json` from its configuration path.
   These contain no private keys, but reveal infrastructure; use a trusted channel.
2. Destination: make the package and `bw` available; run `init` and `unlock` for
   the intended account/server. Obtain vault access independently.
3. Place the selected files in the destination configuration directory (0700
   directories/0600 files), reviewing conflicts rather than overwriting blindly.
4. Run `config` to regenerate machine-specific paths and add its Include locally.
5. Run `doctor`, test selected aliases with `ssh`, then inspect `status`.

Do **not** transfer `session.json`, CLI `bw/`, compile cache, agents/sockets/PIDs,
or source-machine `ssh_config`. Do not blindly copy `config.json`: the destination
may use another CLI path, account or permissions. For a different vault/account,
item IDs may change; run `discover` and explicitly remap profiles by fingerprint.

## Recovery lifecycle

### Create and update

```sh
vw-ssh backup
```

`backup` performs its own sync, gathers every configured SSH identity and optional
legacy identity, verifies private/public fingerprints, and requests an independent
password (at least 16 characters, twice). It writes a **new** versioned encrypted
archive atomically, reads it back and decrypts it to verify the saved bytes. A
failed key aborts the backup; there is no silent partial backup. Existing archives
are never replaced, including with `--output`.

Create a new archive after key rotation, adding/removing connections, changes to
host trust or destination settings. Retain previous successful versions. Copy
encrypted archives to independent storage; store the password separately from
the vault and machine. No timer or stored backup password is installed.

v2 contains portable connection/configuration metadata, verified host keys, public
keys and encrypted private SSH keys. It excludes master passwords, sessions,
CLI authentication caches and source-machine paths. Encryption: Scrypt
`N=131072,r=8,p=1`, random 16-byte salt, AES-256-GCM with random 12-byte nonce and
authenticated format name. There is a 32 MiB archive limit. This is an SSH-key
copy, **not** a complete vault/server backup; it excludes memberships,
`authorized_keys`, login items, attachments and other vault data.

### Restore without the server

Install Python/package/OpenSSH beforehand; offline restore does not need `bw`,
Node, network or login. `cryptography` must already be available to Python.

```sh
# Validate only. No files changed and no agents started.
vw-ssh recover --check /path/to/archive.json.enc

# Restore into a new, empty application home and load keys.
vw-ssh --home /private/recovered-vw-ssh recover --restore /path/to/archive.json.enc
vw-ssh --home /private/recovered-vw-ssh status
```

Review restored metadata and add the generated Include before connecting. Private
keys only enter agents, with a 12-hour recovery lifetime. Without `--restore`,
`recover FILE` only loads keys into this home's agents; use it when configuration
already exists. `--restore` refuses existing configuration, even an initialized
empty one: select a fresh home and merge manually. Invalid password, modified
ciphertext, mismatched keys and unsafe names are rejected before restoration.
Online access after recovery requires a new login; no session is in the archive.

v1 archives can be read. Older v1 archives that omitted legacy metadata require
a private `legacy-identity.json`. Pass `--legacy-file /path/to/legacy-identity.json`
to `recover` when restoring into a fresh home. Do not initialize the destination first.
v1 has no vault settings, so offline SSH recovery can work but a later online
login requires `init`.

After a drill: `vw-ssh --home /private/recovered-vw-ssh lock`. Do not delete or
replace the source archive until an independently stored replacement is verified.

## Upgrade, diagnostics, uninstall

Before upgrading, run `vw-ssh lock` with the old version in each original runtime
environment. From 0.1.0, stop any bundled MCP client, run `vw-ssh --profile agent lock`
with **0.1.0**, and remove its MCP entry. Replace `load all` with on-demand loading
and `load legacy` with `load --legacy` for a standalone identity.

After upgrading, run `vw-ssh unlock` and `vw-ssh config` to
regenerate Python/installation paths. Keep a verified archive before changes. A
copied old `ssh -F` configuration must be regenerated with its matching helper.
Run `doctor` and inspect `status`; do not enable shell tracing around passwords.
CLI error bodies are suppressed deliberately. `lock` before returning to an older
version if session formats differ. No daemon/autostart or remote server changes
are installed.

Older generated SSH configurations lack connection fingerprints and must be regenerated.

Uninstall: lock each used `--home`, remove only the Include you added, then
`pipx uninstall vw-ssh`. User configurations and encrypted archives are retained
for explicit manual removal. Do not delete another application's directories.

## Development and verification

```sh
python3 -m venv .venv
.venv/bin/pip install -e . build
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python scripts/release.py
```

Tests use generated keys, temporary application homes and only their own agents.
They must not access a real vault or modify a user's SSH config. CI runs on Linux
and macOS. See `VERIFICATION.md` for actual release checks and limitations.

## License

[MIT](LICENSE).
