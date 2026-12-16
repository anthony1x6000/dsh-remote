/**
 * HTTPS termination for the tailnet listener.
 *
 * Browsers only expose audio capture, service workers, and the rest of the
 * secure-context surface to `https:` and `localhost`. A plain-HTTP tailnet URL
 * therefore loads the GUI but leaves `navigator.mediaDevices` undefined, which
 * is what a voice plugin needs. This module serves the same DSH listener over
 * TLS on a second port so those features are available from any tailnet device.
 *
 * The listener is a terminating HTTP proxy, not a raw relay: because it ends
 * TLS itself it can also parse the request, which is what lets `lib/index.js`
 * attach the launch token to a tokenless ts.net index load (see
 * `tokenlessIndexUrl`). Upgrades are proxied as raw socket pairs.
 *
 * Certificate order of preference:
 *  1. `DSH_REMOTE_TLS_CERT` + `DSH_REMOTE_TLS_KEY` — operator-supplied files.
 *  2. `tailscale cert <fqdn>` — the tailnet's own trusted certificate. Works
 *     when the CLI can reach the local API (root, or `tailscale set --operator`).
 *  3. A self-signed certificate generated once with `openssl` — no privileges
 *     needed; browsers show a one-time warning and the page is still a secure
 *     context after it is accepted.
 *
 * @module dsh-tailnet/tls
 */

import { X509Certificate } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { request as httpRequest } from 'node:http'
import { connect } from 'node:net'
import { createServer } from 'node:https'

/** Port the HTTPS listener binds when `DSH_REMOTE_HTTPS_PORT` is unset. */
export const DEFAULT_HTTPS_PORT = 8443

/** Listener every relayed connection is handed to. */
const LOOPBACK = '127.0.0.1'

/** Renew before the certificate actually lapses, measured from boot time. */
const RENEW_BEFORE_MS = 30 * 24 * 60 * 60 * 1000

/** Self-signed lifetime in days; regenerated once it is close to expiry. */
const SELF_SIGNED_DAYS = 365

/**
 * The HTTPS port to serve, or `undefined` when HTTPS is switched off.
 * `DSH_REMOTE_TLS=off` disables the listener; any other value (or no value)
 * leaves it on, with `DSH_REMOTE_HTTPS_PORT` choosing the port.
 * @param {NodeJS.ProcessEnv} [env] environment to read.
 * @returns {number | undefined} port to bind, or undefined when disabled.
 */
export function httpsPort(env = process.env) {
  const mode = String(env.DSH_REMOTE_TLS ?? '').trim().toLowerCase()
  if (mode === 'off' || mode === '0' || mode === 'false' || mode === 'none') return undefined
  const wanted = Number(env.DSH_REMOTE_HTTPS_PORT ?? DEFAULT_HTTPS_PORT)
  if (!Number.isInteger(wanted) || wanted < 1 || wanted > 65535) return DEFAULT_HTTPS_PORT
  return wanted
}

/**
 * Where generated certificates live, next to the other per-user plugin state.
 * @param {string} [home] home directory; defaults to the current user's.
 * @returns {string} absolute certificate directory.
 */
export function certificateDir(home = homedir()) {
  return join(home, '.dsh', 'dsh-remote', 'tls')
}

/**
 * Expiry of a PEM certificate in epoch milliseconds.
 * @param {string} pem certificate file contents.
 * @returns {number} expiry, or 0 when the PEM cannot be parsed.
 */
export function certificateExpiry(pem) {
  try {
    return Date.parse(new X509Certificate(pem).validTo)
  } catch {
    return 0
  }
}

/**
 * Whether a cached certificate/key pair can be reused: both files exist and the
 * certificate outlives the renewal window.
 * @param {string} certFile certificate path.
 * @param {string} keyFile private key path.
 * @param {number} now epoch milliseconds of this boot.
 * @returns {boolean} true when the pair is present and still valid.
 */
export function certificateFresh(certFile, keyFile, now) {
  if (!existsSync(certFile) || !existsSync(keyFile)) return false
  try {
    return certificateExpiry(readFileSync(certFile, 'utf8')) > now + RENEW_BEFORE_MS
  } catch {
    return false
  }
}

/**
 * `openssl req` arguments for a self-signed certificate covering every name a
 * browser may dial: the MagicDNS name plus each tailnet address.
 * @param {object} options - certificate parameters.
 * @param {string} options.commonName subject common name (usually the FQDN).
 * @param {string[]} [options.addresses] tailnet IPv4 addresses for the SAN.
 * @param {string} options.certFile certificate output path.
 * @param {string} options.keyFile private key output path.
 * @param {number} [options.days] lifetime in days.
 * @returns {string[]} arguments for `openssl req`.
 */
export function selfSignedArgs({ commonName, addresses = [], certFile, keyFile, days = SELF_SIGNED_DAYS }) {
  const names = [`DNS:${commonName}`, ...addresses.filter(Boolean).map((address) => `IP:${address}`)]
  return [
    'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes',
    '-days', String(days),
    '-keyout', keyFile,
    '-out', certFile,
    '-subj', `/CN=${commonName}`,
    '-addext', `subjectAltName=${names.join(',')}`,
  ]
}

/**
 * Produce a certificate/key pair for the HTTPS listener.
 *
 * Never throws for a missing tailnet certificate: a self-signed pair is
 * generated instead, because a warning the operator can click through is better
 * than a GUI whose microphone button cannot work at all.
 * @param {object} [options] - certificate request.
 * @param {NodeJS.ProcessEnv} [options.env] environment to read.
 * @param {string} [options.fqdn] MagicDNS name, when this machine has one.
 * @param {string[]} [options.addresses] tailnet IPv4 addresses.
 * @param {string} [options.home] home directory for the certificate cache.
 * @param {number} [options.now] epoch milliseconds; the clock for renewal.
 * @param {(line: string) => void} [options.log] announcement sink.
 * @param {typeof execFileSync} [options.run] command seam for tests.
 * @returns {{cert: string, key: string, source: 'files' | 'tailscale' | 'self-signed', certFile: string, keyFile: string}}
 *   PEM material plus where it came from.
 */
export function ensureCertificate({
  env = process.env,
  fqdn = '',
  addresses = [],
  home = homedir(),
  now = Date.now(),
  log = console.log,
  run = execFileSync,
} = {}) {
  const explicitCert = env.DSH_REMOTE_TLS_CERT
  const explicitKey = env.DSH_REMOTE_TLS_KEY
  if (explicitCert || explicitKey) {
    if (!explicitCert || !explicitKey) throw new Error('DSH_REMOTE_TLS_CERT and DSH_REMOTE_TLS_KEY must be set together')
    return {
      cert: readFileSync(explicitCert, 'utf8'),
      key: readFileSync(explicitKey, 'utf8'),
      source: 'files',
      certFile: explicitCert,
      keyFile: explicitKey,
    }
  }

  const dir = certificateDir(home)
  mkdirSync(dir, { recursive: true, mode: 0o700 })

  const name = fqdn.toLowerCase()
  if (name) {
    const certFile = join(dir, `${name}.crt`)
    const keyFile = join(dir, `${name}.key`)
    if (!certificateFresh(certFile, keyFile, now)) {
      try {
        run('tailscale', ['cert', '--cert-file', certFile, '--key-file', keyFile, name], {
          timeout: 60000,
          stdio: ['ignore', 'pipe', 'pipe'],
        })
        chmodSync(keyFile, 0o600)
      } catch (error) {
        log(`dsh-tailnet: no trusted tailnet certificate for ${name} (${messageOf(error)}); using a self-signed one`)
      }
    }
    if (certificateFresh(certFile, keyFile, now)) {
      return { cert: readFileSync(certFile, 'utf8'), key: readFileSync(keyFile, 'utf8'), source: 'tailscale', certFile, keyFile }
    }
  }

  const commonName = name || 'dsh-tailnet'
  const certFile = join(dir, 'self-signed.crt')
  const keyFile = join(dir, 'self-signed.key')
  if (!certificateFresh(certFile, keyFile, now)) {
    run('openssl', selfSignedArgs({ commonName, addresses, certFile, keyFile }), {
      timeout: 60000,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    chmodSync(keyFile, 0o600)
  }
  return { cert: readFileSync(certFile, 'utf8'), key: readFileSync(keyFile, 'utf8'), source: 'self-signed', certFile, keyFile }
}

/**
 * Serve the DSH listener over TLS on each tailnet address. Same obligations as
 * the plain forwarder: only tailnet peers are admitted, and the decrypted
 * request is proxied to the loopback listener so HTTP and WebSocket upgrades
 * behave exactly as they do locally. The browser's Host header rides along
 * (the `/api` fence and the session cookie are authority-bound), while
 * `x-forwarded-proto` is overwritten with `https` — this listener terminated
 * TLS, so that fact is this process's own knowledge, never the client's.
 * @param {object} options - listener parameters.
 * @param {string[]} options.addresses - tailnet addresses to listen on.
 * @param {number} options.port - HTTPS port (a fixed port, not zero).
 * @param {string} options.cert - PEM certificate chain.
 * @param {string} options.key - PEM private key.
 * @param {number} options.targetPort - DSH listener port to relay to.
 * @param {string} [options.targetHost] - DSH listener host.
 * @param {(address: string | undefined) => boolean} [options.allow] - which
 *   peers may connect; default: tailnet addresses only when supplied by caller.
 * @param {(req: import('node:http').IncomingMessage) => string | undefined} [options.rewriteUrl] -
 *   map a request to the path it should be forwarded under, or return
 *   `undefined` to forward it verbatim.
 * @returns {Promise<{bound: {address: string, port: number}[], failures: {address: string, error: Error}[], close(): void}>}
 *   the authorities that bound, the ones that did not, and one disposer.
 */
export async function startTlsServers({
  addresses,
  port,
  cert,
  key,
  targetPort,
  targetHost = LOOPBACK,
  allow = () => true,
  rewriteUrl,
}) {
  const listening = []
  const failures = []
  const sockets = new Set()
  const track = (socket) => {
    sockets.add(socket)
    socket.once('close', () => { sockets.delete(socket) })
    return socket
  }
  await Promise.all(addresses.map((address) => new Promise((resolve) => {
    const server = createServer({ cert, key }, (req, res) => {
      const remoteAddress = req.socket?.remoteAddress
      if (!allow(remoteAddress)) {
        console.error(`dsh-tailnet: refused ${remoteAddress ?? 'unknown peer'} on the HTTPS listener (not a tailnet address)`)
        req.socket?.destroy()
        res.destroy()
        return
      }
      const upstream = httpRequest({
        host: targetHost,
        port: targetPort,
        method: req.method,
        path: rewriteUrl?.(req) ?? req.url,
        headers: { ...req.headers, 'x-forwarded-proto': 'https' },
      }, (response) => {
        res.writeHead(response.statusCode ?? 502, response.headers)
        response.pipe(res)
      })
      track(upstream)
      upstream.once('error', () => {
        if (res.headersSent) res.destroy()
        else {
          res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
          res.end('dsh-tailnet: the local GUI listener is unavailable\n')
        }
      })
      req.pipe(upstream)
    })
    server.on('upgrade', (req, socket, head) => {
      if (!allow(socket.remoteAddress)) {
        console.error(`dsh-tailnet: refused ${socket.remoteAddress ?? 'unknown peer'} on the HTTPS listener (not a tailnet address)`)
        socket.destroy()
        return
      }
      track(socket)
      const upstream = track(connect({ host: targetHost, port: targetPort }))
      upstream.once('error', () => { socket.destroy() })
      socket.once('error', () => { upstream.destroy() })
      upstream.once('connect', () => {
        const headers = { ...req.headers, 'x-forwarded-proto': 'https' }
        const lines = [`${req.method} ${rewriteUrl?.(req) ?? req.url} HTTP/${req.httpVersion}`]
        for (const [name, value] of Object.entries(headers)) {
          if (value === undefined) continue
          for (const item of Array.isArray(value) ? value : [value]) lines.push(`${name}: ${item}`)
        }
        upstream.write(`${lines.join('\r\n')}\r\n\r\n`)
        if (head?.length) upstream.write(head)
        socket.pipe(upstream)
        upstream.pipe(socket)
      })
    })
    server.on('tlsClientError', (_error, socket) => { socket.destroy() })
    server.once('error', (error) => {
      failures.push({ address, error })
      resolve()
    })
    server.listen({ host: address, port }, () => {
      const bound = server.address()
      listening.push({ address, port: typeof bound === 'object' && bound !== null ? bound.port : port, server })
      resolve()
    })
  })))
  return {
    bound: listening.map(({ address, port: boundPort }) => ({ address, port: boundPort })),
    failures,
    close() {
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      for (const { server } of listening) server.close()
    },
  }
}

/** @param {unknown} error @returns {string} a one-line reason. */
function messageOf(error) {
  return error instanceof Error ? error.message : String(error)
}
