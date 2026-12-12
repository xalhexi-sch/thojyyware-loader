# Thojyyware Loader

WinForms loader + online key-auth server for the Thojyyware v13.5 patched build.
Download `ThojyyLoader.exe` from Releases, put this repo's `loader.config.json`
values in a `loader.config.json` next to the exe, and stage `SandboxMenu.Core.dll`
next to the exe (or set `dllPath`). See below for server setup and key admin.


A loader for the patched build in this repo: **online key auth → stage the
patched DLL → launch Unturned**. The injection step itself stays with your
existing injector (the one that calls `OfflineBootstrap.Install()`); this
loader prepares everything it needs and is the gate in front of it.

```
loader/
  server/   Python (stdlib only) auth server + key admin CLI
  client/   C# WinForms loader (.NET 8, x64)
```

## 1. Auth server

```bash
cd loader/server
python3 server.py gen --days 30 --max-hwids 1 --note "buyer tag"
# KEY (save it now, it will not be shown again): THJY-XXXX-XXXX-XXXX-XXXX

python3 server.py serve --host 127.0.0.1 --port 8765
```

Admin commands (same CLI, `--db` defaults to `server_db.json` next to the script):

| Command | What it does |
|---|---|
| `gen [--days N] [--max-hwids N] [--note x]` | New key. `--days 0` = never expires. Plaintext printed once; only its SHA-256 hash is stored. |
| `list` | Keys by id/note/expiry/HWID bindings (no plaintext, ever). |
| `revoke <key-or-id>` | Disable a key immediately. |
| `unbind <key-or-id>` | Clear HWID bindings so the buyer can move PCs. |

Endpoints: `GET /health`, `POST /api/auth` with `{"key": "...", "hwid": "..."}`.
Success returns a session token in the original wire format
`THJY2|<expiry>|<nonce>|<hmac-sha256>` (15 min TTL), with the HMAC keyed by a
per-install secret stored in `server_db.json`.

**Deployment warning:** the server speaks plain HTTP. Localhost testing is
fine; for any real hosting put it behind a TLS reverse proxy (Caddy/nginx)
and use an `https://` URL in the loader config. Back up `server_db.json` —
it contains the token secret and all key hashes.

Tests: `python3 -m unittest test_server -v` (auth flow, HWID binding,
expiry, revoke, unbind, token HMAC).

## 2. Loader client

Build on Windows (or anywhere with the .NET 8 SDK):

```bash
cd loader/client
dotnet build -c Release
# or a single self-contained exe:
dotnet publish -c Release -r win-x64 --self-contained -p:PublishSingleFile=true
```

Edit `loader.config.json` next to the exe:

```json
{
  "serverUrl": "http://127.0.0.1:8765",
  "dllPath": "..\\patched\\SandboxMenu.Core.dll",
  "unturnedExePath": "",
  "launchViaSteam": true,
  "steamAppId": "304930"
}
```

- `dllPath` — patched `SandboxMenu.Core.dll` to stage (relative to the exe,
  or absolute). If it's a Git LFS pointer file the loader tells you to run
  `git lfs pull` instead of staging garbage.
- `unturnedExePath` — direct `Unturned.exe` path; takes precedence over Steam.
- `launchViaSteam` / `steamAppId` — launch via `steam://rungameid/304930`.

## 3. What a successful login does

1. Sends key + HWID (SHA-256 of the Windows MachineGuid) to the auth server.
   First login binds the key to that machine; a different machine gets
   `hwid_mismatch` until an admin runs `unbind`.
2. Stages files in `%LOCALAPPDATA%\Thojyyware\staged\`:
   - `SandboxMenu.Core.dll` (copy of the configured DLL)
   - `session.txt` (the `THJY2|...` token)
   - `handoff.json` (token, expiry, key id, HWID, staged/source paths)
3. Launches Unturned (Steam or exe path from config).
4. Optionally remembers the key, DPAPI-encrypted per Windows user.

Then inject the staged DLL with your injector as before
(`OfflineBootstrap.Install()`).

## Linux test client

`linux_client.py` (repo-root of `loader/`) is a CLI version of the same
flow for testing on Linux — same server protocol, same staged layout
(`~/.local/share/Thojyyware/staged/`), finds the Steam Linux
`Unturned.x86_64` automatically:

```bash
python3 loader/linux_client.py --key THJY-XXXX-XXXX-XXXX-XXXX           # auth + stage + launch
python3 loader/linux_client.py --key THJY-XXXX-XXXX-XXXX-XXXX --no-launch  # auth + stage only
```

The WinForms `ThojyyLoader.exe` itself is Windows-only (Wine is untested).
Note the remaining gap on Linux: *injecting* the staged net48 DLL into the
Linux build's Mono runtime needs a Linux-side injector (e.g. Doorstop-style),
not the Windows injector — auth/staging/launch are fully testable today,
injection is a separate step.

## Honest limitations

- **The patched DLL does not verify this token** — `patched-src` runs an
  offline session by design. The key gate here is enforced by the loader
  (same as every client-side loader: anyone who patches the loader gets
  around it). Treat keys as *distribution control*, not DRM.
- If you later want the DLL itself to require a server-issued entitlement,
  verify the `THJY2|...` HMAC inside `OfflineBootstrap.Install()` instead of
  unconditionally calling `EnableOfflineSession()`.
- Plain HTTP without a TLS proxy leaks keys/tokens on the wire. Don't.
