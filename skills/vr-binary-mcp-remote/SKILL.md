---
name: vr-binary-mcp-remote
description: Configure and troubleshoot binary-mcp across machines — the remote MCP server (HTTP/TLS transport) and the remote x64dbg bridge (Obsidian plugin over TLS). Covers the two arrangements and when to pick each, every environment key and obsidian.ini key, certificate generation with machine-store plus private-key ACL, pinned tokens, firewall scoping, per-device multi-instance mcp.json, and the failure signatures (401, 0x80090331, ERROR_PIPE_BUSY 231, ERROR_ACCESS_DENIED 5, missing CA at endpoint resolution, endpoint override). Use when setting up a new debugger VM, a second device, a cross-host deployment, or when a remote x64dbg call fails before reaching the debugger.
---

# vr-binary-mcp-remote

Reference: `/opt/binary-mcp/docs/remote-access.md` (full) and
`docs/remote-setup.md` (short). This skill is the operational checklist plus
the failure signatures seen in the lab.

## Which arrangement

| | What crosses the network | Use when |
|---|---|---|
| **Remote MCP server** | The MCP protocol. Server, Ghidra and x64dbg all live on the debugger host | Sample must stay in the VM, or the client machine is untrusted |
| **Remote x64dbg bridge** | Only the x64dbg HTTP hop. Server + Ghidra stay with the client | Analysis brain outside the VM; Ghidra wants a bigger machine |

The bridge arrangement is what the lab runs (two VMs). Both can be combined
later; they are independent.

## Remote x64dbg bridge — Windows side

Files live beside the plugin (`<x64dbg>\release\x64\plugins`):
`obsidian.dp64`, `obsidian_server.exe`, `obsidian.ini`, `obsidian_server.log`.

`obsidian.ini` (ASCII, no BOM, no spaces around `=`):

```ini
[listener]
bind=10.10.40.25
port=8765
tls_cert_thumbprint=<SHA-1 thumbprint, 40 hex>
machine_store=1
allow_clients=10.10.40.24
token=<32-256 chars, RFC 6750 token68>
```

- `machine_store=1` reads `LocalMachine\My`; without it the server reads
  `CurrentUser\My` of **whichever account launched x64dbg**. That is the
  single most common "server starts then exits" cause.
- `token=` pins the token. Without it the plugin generates a new one every
  load, so a remote client 401s after every x64dbg restart.
- `allow_clients` accepts addresses or CIDRs (`10.0.0.0/24`, never
  `10.0.0.5/24`). It is checked at `accept()`, before TLS: a denied peer sees
  a connection reset, and the log says `Refusing connection from <ip>`.
- Any malformed value refuses the **whole file**, and the plugin exits 2.

Cert (run as admin; `CurrentUser\My` also works but then the ACL is per-user):

```powershell
$ip = "10.10.40.25"
$c = New-SelfSignedCertificate -Type SSLServerAuthentication -Subject "CN=$ip" `
  -TextExtension @("2.5.29.17={text}IPAddress=$ip") `
  -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(1)
$c.Thumbprint   # -> tls_cert_thumbprint
```

The SAN is mandatory — verification fails much later without it, naming the
wrong thing.

**Private-key ACL.** A machine-store key is readable by SYSTEM and
Administrators; a non-elevated process has `Administrators` deny-only. Grant
the debugger account read explicitly:

```powershell
$rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
$u = $rsa.Key.UniqueName
icacls "C:\ProgramData\Microsoft\Crypto\Keys\$u" /grant "<user>:R"
```

Redo this whenever the certificate is regenerated.

Export the public half for the client (no private key):

```powershell
$pem = "-----BEGIN CERTIFICATE-----`n" +
       [Convert]::ToBase64String($c.RawData, 'InsertLineBreaks') +
       "`n-----END CERTIFICATE-----`n"
Set-Content -Path "$HOME\obsidian-debugger.pem" -Value $pem -Encoding ascii
```

Firewall — scope to the client, not `Any` (elevated):

```powershell
New-NetFirewallRule -DisplayName "Obsidian x64dbg bridge" -Direction Inbound `
  -Action Allow -Protocol TCP -LocalPort 8765 -RemoteAddress 10.10.40.24 -Profile Private
```

Startup: the plugin only exists while x64dbg runs. **One x64dbg per machine** —
the pipe name is fixed, so a second instance fails at load (`231` busy, or `5`
access-denied when the existing pipe belongs to another account). Pick one
launcher (manual window or a scheduled task), never both.

## Remote x64dbg bridge — client side

Environment for the bridge (per server instance; `os.environ` beats `.env`):

```
BINARY_MCP_REMOTE_ALLOW=1
X64DBG_HOST=10.10.40.25
X64DBG_PORT=8765
X64DBG_TLS_CA=/opt/binary-mcp/obsidian-cert.pem
OBSIDIAN_AUTH_TOKEN=<the pinned token>
```

- Non-loopback endpoints require **all three**: `REMOTE_ALLOW`, a CA, an
  explicit token. The CA path is validated at **endpoint resolution**, before
  any request (`DebuggerEndpointError: X64DBG_TLS_CA does not point at a file`).
- Wildcard binds are refused always; loopback needs no opt-in and reads the
  plugin's `%TEMP%` token file instead.
- One endpoint per server **process**: `x64dbg_connect` may restate the
  configured host/port but raises `EndpointOverrideError` on anything else.
  A second device is a second server instance.

Multi-device `mcp.json` shape (one entry per VM; separate caches so two Ghidra
runs do not share a project dir):

```json
"binary-mcp-canary": {
  "type": "stdio",
  "command": "/home/kali/.local/bin/uv",
  "args": ["--directory", "/opt/binary-mcp", "run", "python", "-m", "src.server"],
  "cwd": "/opt/binary-mcp",
  "env": {
    "GHIDRA_HOME": "/opt/ghidra_12.1.3_PUBLIC",
    "BINARY_MCP_ALLOWED_DIRS": "/home/kali/vr-lab:/tmp",
    "BINARY_CACHE_DIR": "/home/kali/ghidra_mcp_cache-canary",
    "BINARY_MCP_REMOTE_ALLOW": "1",
    "X64DBG_HOST": "10.10.40.25",
    "X64DBG_PORT": "8765",
    "X64DBG_TLS_CA": "/opt/binary-mcp/obsidian-cert.pem",
    "OBSIDIAN_AUTH_TOKEN": "<pinned token>"
  }
}
```

Verify from the client:

```bash
curl -sS --cacert <ca.pem> -H "Authorization: Bearer <token>" \
  -H "Host: <vm-ip>" https://<vm-ip>:8765/api/status
```

Then `x64dbg_session(op="status")` over MCP — `not_loaded` with a plugin
version means the bridge is healthy.

## Remote MCP server (HTTP transport)

Server side, SSH tunnel (recommended — no certificates):

```bash
BINARY_MCP_TRANSPORT=http \
BINARY_MCP_HTTP_TOKEN=$(openssl rand -hex 32) \
uv run python -m src.server
# client: ssh -N -L 8770:127.0.0.1:8770 user@host-b
```

Direct LAN with TLS — all three required for a non-loopback bind, wildcard
refused:

```bash
BINARY_MCP_TRANSPORT=http \
BINARY_MCP_HTTP_HOST=192.168.1.50 \
BINARY_MCP_REMOTE_ALLOW=1 \
BINARY_MCP_REMOTE_TLS_CERT=/etc/binary-mcp/server.crt \
BINARY_MCP_REMOTE_TLS_KEY=/etc/binary-mcp/server.key \
BINARY_MCP_HTTP_TOKEN=<64 hex> \
BINARY_MCP_REMOTE_CLIENT_ALLOWLIST=192.168.1.10 \
uv run python -m src.server
```

- DNS names clients dial must be in `BINARY_MCP_HTTP_ALLOWED_HOSTS`, or the
  request is refused as a possible rebinding attempt.
- Mutual TLS: add `BINARY_MCP_REMOTE_TLS_CA=<client CA>`; a client without a
  certificate that CA signed fails the handshake before the token is read.
- The allowlist trusts the socket peer; `X-Forwarded-For` is ignored, so it is
  meaningless behind a reverse proxy.
- Registration is client-specific (`claude mcp add --transport http ...` with
  an `Authorization: Bearer` header); the tool surface is the same as stdio.

## Failure signatures

| Symptom | Cause |
|---|---|
| `TLS: no certificate with that thumbprint in CurrentUser\MY` then exit | Cert is in another account's store; use `machine_store=1` + `LocalMachine\My` + key ACL |
| `TLS: handshake failed (0x80090331)` | `SEC_E_ALGORITHM_MISMATCH` — a TLS-1.3-only client; the listener is TLS 1.2 only |
| `Failed to create named pipe: 231` | Another x64dbg owns the pipe (`ERROR_PIPE_BUSY`) |
| `Failed to create named pipe: 5` | Pipe owned by a **different account** (`ERROR_ACCESS_DENIED`) |
| 401 `WWW-Authenticate: Bearer` | Missing/wrong token, or the token rotated (unpinned ini) |
| Connection reset, no HTTP response | `allow_clients` refused it before the handshake |
| 400 `Host not allowed` / `Origin not allowed` | Name not in allowed hosts, or a browser-origin request |
| 403 `Client address not permitted` | Peer outside `BINARY_MCP_REMOTE_CLIENT_ALLOWLIST` (server transport) |
| `X64DBG_TLS_CA does not point at a file` | CA validated at endpoint resolution; fix the path |
| `host=... is not the configured debugger endpoint` | Per-call host switching is refused; change `X64DBG_HOST` and reconnect |
| Timeout reaching a host that is up | `HTTPS_PROXY` routing the debugger connection; add it to `no_proxy` |

## Rotation and lifecycle

- Pinned tokens live as long as the ini: treat as a long-lived secret; rotate
  by editing `token=` on the VM and `OBSIDIAN_AUTH_TOKEN` on the client.
- Certificates are usually 1 year; on renewal, update `tls_cert_thumbprint`,
  redo the key ACL, and replace the client CA pem (same path is fine).
- VM snapshots: the fix lives in `obsidian.ini`, `LocalMachine\My` and the key
  ACL. A rollback older than the fix loses all three — re-apply, do not debug
  the client first.

## Lab instantiation (current)

| VM | IP | x64dbg install | Plugin dir |
|---|---|---|---|
| canary | 10.10.40.25 | `C:\tools\snapshot_2026-05-27_12-11\release` | `...\release\x64\plugins` |
| win-server | 10.10.40.27 | `C:\x64\release` | `...\release\x64\plugins` |

Both: `machine_store=1`, `allow_clients=10.10.40.24`, pinned tokens, TLS 1.2.
Client instances: `binary-mcp-canary`, `binary-mcp-winserver`; CAs
`/opt/binary-mcp/obsidian-cert.pem` and `/home/kali/obsidian-winserver.pem`.
