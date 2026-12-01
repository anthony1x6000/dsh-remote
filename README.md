# dsh-remote

[![ci](https://github.com/anthony1x6000/dsh-remote/actions/workflows/ci.yml/badge.svg)](https://github.com/anthony1x6000/dsh-remote/actions/workflows/ci.yml)

Serve [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (`dsh web`) over [Tailscale](https://tailscale.com), so your tailnet can reach the GUI — with model and API-key editing intact.

## Install

Install the bundle into your `web` profile (pnpm only — no profile hand-editing). It must be a profile whose bundles include the `connection` and `webserver` rows (i.e. `web`): on a base-only profile the install fails loud.

```sh
dsh plugin --profile web add "github:anthony1x6000/dsh-remote#main"
```

Verify the layer without booting:

```sh
dsh --profile web --dump-config | grep -A 2 'id: connection'
```

Then restart `dsh web` for the new bundle layer to take effect (bundle installs need a restart; repository plugins don't).

To uninstall: `dsh plugin --profile web remove dsh-remote` (then restart). Note `remove` prunes the bundle layer but never touches your own patch file.

Bring Tailscale up **before** starting the server: the plugin samples the interfaces once at boot. Then:

```sh
dsh web
```

DSH still binds its loopback listener, and the bundle prints a tokenized tailnet URL for each Tailscale address, plus the HTTPS URL that gives browsers a secure context:

```
dsh web: http://127.0.0.1:3080?token=...
dsh-remote: http://100.x.y.z:3080?token=...
dsh-remote: http://machine.tail-scale.ts.net:3080?token=...
dsh-remote: https://100.x.y.z:8443?token=...
dsh-remote: https://machine.tail-scale.ts.net:8443?token=...
```

The MagicDNS name line appears when `tailscale status` names this machine: browsers reach it by that name, so the name is both printed and added to the fence authorities next to the addresses.

Open the `dsh-remote` line from any tailnet device.

## How It Works

DSH binds one concrete address and **rejects wildcard listens**: `0.0.0.0` is a refused configuration, not an oversight. So this bundle does not rewrite the `webserver` row. It forwards each Tailscale IPv4 address at the same port to DSH's loopback listener over raw TCP — HTTP, WebSocket upgrades, and TLS pass through unchanged, and the local GUI keeps working on `127.0.0.1`.

Three obligations follow from that:

- **Fence authorities** — the `/api` Host fence accepts the webserver's own bind address only, so each forwarded address is added to Connection's `trustedHosts`. Without it every tailnet API call would answer 403.
- **Plugin fences** — a host plugin that keeps its own loopback fence cannot see Connection's `trustedHosts`, and the [dsh-notion](https://github.com/anthony1x6000/dsh-notion-connector) connector is one: its settings API trusts the browser's exact `host:port`. When that connector is installed in the active profile, dsh-remote adds the forwarded authorities to `allowedHosts` in `~/.dsh/notion.json` at boot, so its settings page also works from the tailnet URL. Only the allowlist is touched — the token and workspace fields survive — and nothing is written when the connector is absent.
- **Operator transport** — DSH keeps its settings and credential surfaces loopback-only: a page off loopback marks itself non-privileged, creates the settings mirror in memory mode, and never touches the Host document. A tailnet browser would therefore see read-only models and disabled API-key forms. The bundle injects the same transport global the desktop shell uses (`__DSH_TRANSPORT__ = { ownsHost: true }`), which restores host-persisted settings and credential writes.

## HTTPS for secure-context features

Browsers only hand out secure-context APIs — microphone and camera capture,
service workers, clipboard writes — to `https:` origins (and `localhost`). A
plain-HTTP tailnet page loads the GUI fine but leaves `navigator.mediaDevices`
undefined, so features such as the
[dsh-voice-parakeet](https://github.com/anthony1x6000/dsh-voice-parakeet)
dictation button cannot record.

The bundle therefore serves the same listener over TLS on
`DSH_REMOTE_HTTPS_PORT` (default `8443`) next to the plain forwarder. It
terminates TLS and relays the decrypted stream to DSH's loopback listener, so
HTTP and WebSocket upgrades behave exactly as they do locally, and both the
plain and the HTTPS port are added to the plugin fences.

The certificate is chosen in this order:

1. `DSH_REMOTE_TLS_CERT` + `DSH_REMOTE_TLS_KEY` — files you supply.
2. `tailscale cert <fqdn>` — the tailnet's own trusted certificate. This needs
   the CLI to reach the local API: run as root, or grant your user operator
   rights once with `sudo tailscale set --operator=$USER`. The certificate is
   requested at boot and reused until it is 30 days from expiry.
3. A self-signed certificate, generated once with `openssl` into
   `~/.dsh/dsh-remote/tls/` (private key mode `0600`). Nothing needs
   privileges; each browser shows a one-time warning, and after accepting it
   the page is a normal secure context.

Set `DSH_REMOTE_TLS=off` to serve plain HTTP only, or
`DSH_REMOTE_HTTPS_PORT=9443` to move the listener.

The HTTPS listener admits tailnet peers only, exactly like the plain forwarder,
and the launch token and session cookie still authenticate the browser.

The PortableTailscale bridge is not covered: that node terminates the tunnel
itself and forwards plain HTTP, so a bridged deployment keeps the plain origin
and its secure-context limits.

## No Tailscale installation (PortableTailscale bridge)

On a machine without Tailscale — or where you cannot install it — dsh-remote
bridges the GUI through [PortableTailscale](https://github.com/anthony1x6000/PortableTailscale),
an ephemeral userspace tailnet node that needs no administrator rights and
installs nothing. The node serves the port inside its tunnel and relays to
DSH's loopback listener, so DSH's own configuration is untouched.

1. Download `PortableTailscale` (Linux or Windows build) from its Actions
   artifacts and put it anywhere.
2. Point dsh-remote at it and boot:

   ```sh
   export DSH_REMOTE_PORTABLE_BIN=/path/to/PortableTailscale
   # optional: DSH_REMOTE_PORTABLE_HOSTNAME=my-dsh-host — the tailnet name,
   # defaulting to this machine's hostname
   dsh web
   ```

3. dsh-remote starts the node with `--forward 3080:3080`; complete the
   per-boot Tailscale sign-in when the node prints its URL, and then:

   ```
   dsh-remote (portable): http://my-dsh-host:3080?token=...
   ```

Open that URL from any tailnet device running PortableTailscale (browsers
through its installed PAC, `curl -x socks5h://...` otherwise). The tailnet
name in the URL is the trusted `/api` authority, and remote model and API-key
editing work exactly as over real Tailscale. Ephemeral means what it says:
every boot is a new node and asks for sign-in once; nothing persists.

Note that the bridge, like the forwarder, relays to loopback: DSH sees every
connection as coming from the local machine, per-client source addresses are
not preserved, and the tailnet ACL is the only access gate.

## Security

**Tailnet only.** The forwarders listen on the Tailscale addresses and also
check each peer: anything outside `100.64.0.0/10` and `fd7a:115c:a1e0::/48` is
dropped before a byte reaches DSH (and logged as `dsh-remote: refused …`).
Linux accepts packets for a local address on any interface, so without this a
LAN host with a route to the Tailscale IP could reach the forwarder over
ethernet; Tailscale's firewall already drops tailnet source addresses that do
not arrive on `tailscale0`. DSH itself still listens on loopback only.

Admission is unchanged: the launch token and signed session cookie still authenticate every browser, and credential **reads** stay redacted, so stored key values never cross the wire. But a tailnet browser is treated as the operator: anyone holding a working URL can repoint providers and overwrite keys. Treat the printed `dsh-remote` URL as a root credential and keep the tailnet ACL for port 3080 restricted.

The forwarder relays to loopback, so DSH sees every connection as coming from the local machine; per-client source addresses are not preserved.

## Temporary / Ad-hoc Usage

If you prefer not to modify `~/.dsh/profiles/web/cordis.patch.yml`, you can boot with the `--patch` flag directly:

```sh
dsh web --patch <path-to>/cordis.patch.yml
```

## Files

| File | Description |
|---|---|
| `package.json` | Bundle manifest (`dsh.bundle.patch`) and the plugin entry point |
| `cordis.patch.yml` | Bundle layer: the `connection` trust authorities plus the `remote-operator` host row |
| `lib/index.js` | Host plugin: tailnet TCP forwarders, fence authorities, operator transport global, HTTPS bring-up |
| `lib/relay.js` | Byte relay shared by the plain and TLS listeners |
| `lib/tls.js` | Certificate acquisition (`files` → `tailscale cert` → self-signed) and the TLS listener |
| `selfcheck.ts` | Verification test for the manifest, patch, injection table, and forwarder relay |

## Verification

```sh
node --experimental-strip-types selfcheck.ts
ss -tlnp | grep 3080        # one loopback listener by DSH, one per tailnet address
```

## Troubleshooting

- **No `dsh-remote:` URL printed** — the interface scan found no Tailscale IPv4. Confirm `tailscale up` and `ip -4 addr show tailscale0`, then restart `dsh web`.
- **Tailnet requests answer 403** — something replaced the `connection` row's `trustedHosts` in a later profile layer; it must keep spreading `ctx.remoteBind.authorities`.
- **Port already in use on the tailnet address** — another process owns that address/port; the plugin logs the failed authority and keeps serving the rest.
- **`navigator.mediaDevices` is undefined / a voice plugin cannot record** — the page is on `http://`. Open the printed `https://…` URL instead (or `DSH_REMOTE_HTTPS_PORT` if 8443 is taken).
- **The browser warns about the certificate** — no trusted tailnet certificate was available, so a self-signed one is served. Accept it once, or run `sudo tailscale set --operator=$USER` and restart to let `tailscale cert` issue a real one.
