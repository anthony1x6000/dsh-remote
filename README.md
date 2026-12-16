# dsh-tailnet

[![ci](https://github.com/anthony1x6000/dsh-tailnet/actions/workflows/ci.yml/badge.svg)](https://github.com/anthony1x6000/dsh-tailnet/actions/workflows/ci.yml)

Serve [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (`dsh web`) over [Tailscale](https://tailscale.com), so your tailnet can reach the GUI — with model and API-key editing intact.

## Install

Install the bundle into your `web` profile (pnpm only — no profile hand-editing). It must be a profile whose bundles include the `connection` and `webserver` rows (i.e. `web`): on a base-only profile the install fails loud.

The package is named **dsh-tailnet**. It was renamed from `dsh-remote` so it can be installed beside the SSH remote-workspaces plugin whose upstream package is also `dsh-remote` ([anthony1x6000/dsh-remote-sub](https://github.com/anthony1x6000/dsh-remote-sub)). The repository was renamed to [anthony1x6000/dsh-tailnet](https://github.com/anthony1x6000/dsh-tailnet) too (GitHub redirects the old `dsh-remote` URL); the `DSH_REMOTE_*` environment variables and the `~/.dsh/dsh-remote/tls` certificate directory keep their old names.

```sh
dsh plugin --profile web add "github:anthony1x6000/dsh-tailnet#main"
```

Verify the layer without booting:

```sh
dsh --profile web --dump-config | grep -A 2 'id: connection'
```

Then restart `dsh web` for the new bundle layer to take effect (bundle installs need a restart; repository plugins don't).

Upgrading is its own step: `add` with the same `#main` specifier reuses the commit already pinned in `pnpm-lock.yaml`, so it can report success and change nothing. Move the install deliberately and check what the profile runs:

```sh
dsh plugin --profile web update dsh-tailnet        # re-resolves #main
test -f ~/.dsh/profiles/web/node_modules/dsh-tailnet/lib/announce.js && echo current
```

Pin `github:anthony1x6000/dsh-tailnet#<commit>` instead when you want a fixed version rather than the branch head.

To uninstall: `dsh plugin --profile web remove dsh-tailnet` (then restart). Note `remove` prunes the bundle layer but never touches your own patch file.

Bring Tailscale up **before** starting the server: the plugin samples the interfaces once at boot. Then:

```sh
dsh web
```

DSH still binds its loopback listener. The bundle then tests every tailnet URL it could offer with a real request and prints only the ones that actually reach DSH, so the URL you copy works right now:

```
dsh web: http://127.0.0.1:3080/?token=...
dsh-tailnet: open: https://machine.tail-scale.ts.net:3080
dsh-tailnet: also: https://100.x.y.z:8443/?token=...
```

An `https://` URL on the machine's `*.ts.net` name needs **no token**: arriving over HTTPS on that name already proves the browser came through the tailnet (trusted certificate, or `tailscale serve` in front), so the first page load exchanges an internally-supplied token for the usual session cookie and later visits just work. IP URLs and plain-HTTP URLs keep their `?token=…`. Set `DSH_REMOTE_TOKENLESS_TSNET=off` to put the token back on every URL.

- `open:` is the URL to use from any tailnet device. Trusted HTTPS wins, then plain HTTP.
- `also:` is another verified route to the same GUI.
- A listener that failed to bind contributes **no** URL, so a dead port can never be printed.
- A verified HTTPS URL whose certificate the browser does not trust is printed as `dsh-tailnet: self-signed: …` with the browser-warning caveat, never as `open:` — and only when no trusted HTTPS URL answered. Once one does, the fallback is left out: the warning returns on every reload, so the only useful answer is the trusted URL. If the fallback is all you have, `sudo tailscale set --operator=$USER` (or a certificate placed with `DSH_REMOTE_TLS_CERT`/`DSH_REMOTE_TLS_KEY`) removes it for good.
- When nothing answers, the bundle says `none of N candidate URL(s) answered` instead of inviting a click that cannot work.

The MagicDNS name is tested next to the interface addresses: browsers reach this machine by that name, so it is both announced and added to the fence authorities.

Already running `tailscale serve` on the tailnet port? The plain forwarder then loses the bind with `EADDRINUSE` (the error is logged), and the plugin tests the incumbent's `https://` URL instead. A served deployment therefore prints the serve URL, not a dead plain-HTTP one.

That incumbent is also a complete front door, so no second HTTPS listener is opened beside it: `dsh-tailnet: 3080 is already served over HTTPS by another process; not opening a second HTTPS port`. One GUI, one port, one certificate — the trusted one. `DSH_REMOTE_TLS=off` states the same intent explicitly and skips the certificate work entirely; `DSH_REMOTE_HTTPS_PORT` relocates the listener when you do want one of your own.

## How It Works

DSH binds one concrete address and **rejects wildcard listens**: `0.0.0.0` is a refused configuration, not an oversight. So this bundle does not rewrite the `webserver` row. It forwards each Tailscale IPv4 address at the same port to DSH's loopback listener over raw TCP — HTTP, WebSocket upgrades, and TLS pass through unchanged, and the local GUI keeps working on `127.0.0.1`.

Three obligations follow from that:

- **Fence authorities** — the `/api` Host fence accepts the webserver's own bind address only, so each forwarded address is added to Connection's `trustedHosts`. Without it every tailnet API call would answer 403.
- **Plugin fences** — a host plugin that keeps its own loopback fence cannot see Connection's `trustedHosts`, and the [dsh-notion](https://github.com/anthony1x6000/dsh-notion-connector) connector is one: its settings API trusts the browser's exact `host:port`. When that connector is installed in the active profile, dsh-tailnet adds the forwarded authorities to `allowedHosts` in `~/.dsh/notion.json` at boot, so its settings page also works from the tailnet URL. Only the allowlist is touched — the token and workspace fields survive — and nothing is written when the connector is absent.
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
and the session cookie still authenticates the browser. On a `*.ts.net` name
the launch token is supplied internally on the first index load instead of
riding in the URL (see the tokenless note under Install); IP authorities keep
the token.

The PortableTailscale bridge is not covered: that node terminates the tunnel
itself and forwards plain HTTP, so a bridged deployment keeps the plain origin
and its secure-context limits.

## No Tailscale installation (PortableTailscale bridge)

On a machine without Tailscale — or where you cannot install it — dsh-tailnet
bridges the GUI through [PortableTailscale](https://github.com/anthony1x6000/PortableTailscale),
an ephemeral userspace tailnet node that needs no administrator rights and
installs nothing. The node serves the port inside its tunnel and relays to
DSH's loopback listener, so DSH's own configuration is untouched.

1. Download `PortableTailscale` (Linux or Windows build) from its Actions
   artifacts and put it anywhere.
2. Point dsh-tailnet at it and boot:

   ```sh
   export DSH_REMOTE_PORTABLE_BIN=/path/to/PortableTailscale
   # optional: DSH_REMOTE_PORTABLE_HOSTNAME=my-dsh-host — the tailnet name,
   # defaulting to this machine's hostname
   dsh web
   ```

3. dsh-tailnet starts the node with `--forward 3080:3080`; complete the
   per-boot Tailscale sign-in when the node prints its URL, and then:

   ```
   dsh-tailnet (portable): http://my-dsh-host:3080/?token=...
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
dropped before a byte reaches DSH (and logged as `dsh-tailnet: refused …`).
Linux accepts packets for a local address on any interface, so without this a
LAN host with a route to the Tailscale IP could reach the forwarder over
ethernet; Tailscale's firewall already drops tailnet source addresses that do
not arrive on `tailscale0`. DSH itself still listens on loopback only.

Admission is unchanged for IP and plain-HTTP URLs: the launch token and signed session cookie still authenticate every browser, and credential **reads** stay redacted, so stored key values never cross the wire. The exception is `https://` on this machine's `*.ts.net` name, which needs no token (see above): the tailnet is the admission there, so **any tailnet device's browser** can open it — that is the convenience being bought, and it is also the exposure. Set `DSH_REMOTE_TOKENLESS_TSNET=off` if a per-boot token on those URLs matters more. But a tailnet browser is treated as the operator either way: anyone holding a working URL can repoint providers and overwrite keys. Treat the printed `dsh-tailnet` URL as a root credential and keep the tailnet ACL for port 3080 restricted.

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
| `selfcheck.ts` | Verification test for the manifest, patch, announcements, tokenless rewrite, and listeners |

## Verification

```sh
node --experimental-strip-types selfcheck.ts
ss -tlnp | grep 3080        # one loopback listener by DSH, one per tailnet address
```

## Troubleshooting

- **No `dsh-tailnet:` URL printed** — the interface scan found no Tailscale IPv4. Confirm `tailscale up` and `ip -4 addr show tailscale0`, then restart `dsh web`.
- **Tailnet requests answer 403** — something replaced the `connection` row's `trustedHosts` in a later profile layer; it must keep spreading `ctx.remoteBind.authorities`.
- **`cannot listen on … EADDRINUSE`** — another program (`tailscale serve` is the usual one) already owns that tailnet port. The plugin keeps serving the rest, and the announcement tests the incumbent's URL, so the printed `open:` line still works.
- **`navigator.mediaDevices` is undefined / a voice plugin cannot record** — the page is on `http://`. Open the printed `https://…` URL instead (or `DSH_REMOTE_HTTPS_PORT` if 8443 is taken).
- **The browser warns about the certificate** — no trusted tailnet certificate was available, so a self-signed one is served and announced as `dsh-tailnet: self-signed: …`. This line only appears when no trusted HTTPS URL answered: front the port with `tailscale serve`, run `sudo tailscale set --operator=$USER` and restart, or point `DSH_REMOTE_TLS_CERT`/`DSH_REMOTE_TLS_KEY` at a real certificate. Either way the line disappears.
- **Nothing listens on the HTTPS port any more** — intended, when another process already serves the tailnet port over HTTPS. Set `DSH_REMOTE_TLS=off` if you want the plugin never to attempt a certificate at all, or `DSH_REMOTE_HTTPS_PORT` to give it a port of its own.
- **`dsh-tailnet: open: …` does not load but `also:` does** — the two routes differ in certificate trust (an IP address is not in the tailnet certificate). Prefer the MagicDNS `open:` line.
- **A tokenless `https://…ts.net` URL answers 401** — the load did not prove HTTPS on a ts.net name: a bookmark on the IP or plain-HTTP URL, a `tailscale serve` setup that does not forward `x-forwarded-proto`, or `DSH_REMOTE_TOKENLESS_TSNET=off`. Open the printed line as-is, or add the token from the loopback URL DSH prints.
- **`systemctl status dsh-web` shows plain `http://…` URLs that do not load** — the profile still runs an older copy of the plugin, one from before URLs were verified. `add` keeps the locked commit and bundle code only changes on restart: run `dsh plugin --profile web update dsh-tailnet`, restart, and the journal tail ends with `dsh-tailnet: open: https://…`.
