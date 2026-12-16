import assert from 'node:assert'
import { execFileSync } from 'node:child_process'
import { X509Certificate } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { connect } from 'node:net'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { connect as tlsConnect } from 'node:tls'
import { pathToFileURL } from 'node:url'

const root = import.meta.dirname

interface Manifest {
  name: string
  main?: string
  exports?: Record<string, unknown> | string
  files: string[]
  dsh?: { bundle?: { patch?: string } }
}

const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as Manifest
assert.strictEqual(manifest.name, 'dsh-tailnet', 'package name identifies the bundle')
const patchRel = manifest.dsh?.bundle?.patch
assert(typeof patchRel === 'string' && patchRel.length > 0, 'package.json must declare dsh.bundle.patch')
const patchContent = readFileSync(join(root, patchRel), 'utf8')
const patchFile = patchRel.replace(/^\.\//u, '')
assert(manifest.files.includes(patchFile), 'files must ship the patch layer')

// DSH rejects a wildcard bind outright, so the bundle must not rewrite the
// webserver row; it forwards the tailnet address to DSH's own loopback listener.
assert(!patchContent.includes('id: webserver'), 'patch must leave the webserver row alone')
assert(!patchContent.includes('0.0.0.0'), 'patch must never request a wildcard bind')
// The forwarder's authority is not the webserver's bind IP, so the /api fence
// has to be told about it or every tailnet request answers 403.
assert.match(patchContent, /- id: connection\n\s+inject: \[webStartup, remoteBind\]/u, 'connection must wait for the forwarder authorities')
assert.match(patchContent, /trustedHosts: !!js "\[\.\.\.ctx\.webStartup\.trustedHosts, \.\.\.ctx\.remoteBind\.authorities\]"/u, 'connection must trust the forwarded authorities')
// The entry-list dialect tags SCALARS: `!!js [...]` would tag a sequence node
// and fail install validation with `unknown tag`.
assert(!/!!js\s*\[/u.test(patchContent), '!!js expressions must be quoted scalars, not tagged sequences')
assert.match(patchContent, /- id: remote-operator\n\s+name: 'dsh-tailnet'/u, 'patch must insert the remote-operator row')

assert(typeof manifest.main === 'string' && manifest.main.length > 0, 'package.json must declare the plugin entry')
const entryFile = manifest.main.replace(/^\.\//u, '')
assert(manifest.files.includes(entryFile), 'files must ship the plugin entry')
const exported = typeof manifest.exports === 'string' ? manifest.exports : manifest.exports?.['.']
assert(exported !== undefined, 'package.json must export the plugin entry')

type Forwarders = {
  bound: { address: string, port: number }[]
  failures: { address: string, error: Error }[]
  close(): void
}
interface ForwarderOptions {
  addresses: string[]
  port: number
  targetPort: number
  allow?: (address: string | undefined) => boolean
}
interface TlsOptions extends ForwarderOptions {
  cert: string
  key: string
  rewriteUrl?: (req: { method?: string, url?: string, headers: Record<string, string | string[] | undefined> }) => string | undefined
}
interface Certificate {
  cert: string
  key: string
  source: string
  certFile: string
  keyFile: string
}

/** One URL under consideration, and whether the browser would trust it. */
type Candidate = { url: string, kind: 'https' | 'http' | 'self-signed', ca?: string }
interface CandidateOptions {
  fqdn?: string
  port: number
  securePort?: number
  plain?: { bound?: { address: string }[], failures?: { address: string, error: Error }[] }
  tls?: { bound?: { address: string }[], failures?: { address: string, error: Error }[], source?: string }
  cert?: string
}

/** Incoming request facts the tokenless middleware reads and rewrites. */
type RequestFacts = {
  method?: string
  url?: string
  headers: Record<string, string | string[] | undefined>
}

const plugin = await import(pathToFileURL(join(root, entryFile)).href) as {
  name: string
  inject: string[]
  apply(ctx: unknown): void
  startForwarders(options: ForwarderOptions): Promise<Forwarders>
  serveTailnet(ctx: unknown, options: { addresses: string[], fqdn: string, port: number, securePort: number | undefined }): () => void
  isTailnetAddress(address: string | undefined): boolean
  tailscaleIPv4(interfaces?: Record<string, { address: string, family: string, internal: boolean }[]>): string[]
  tailscaleFqdn(): string
  parseTailscaleFqdn(json: string): string
  fenceHosts(authorities: string[], port: number): string[]
  isTsNetHost(host: string | undefined): boolean
  tokenlessEnabled(env?: NodeJS.ProcessEnv): boolean
  tokenlessIndexUrl(options: { method?: string, url?: string, host?: string, forwardedProto?: string | string[], token?: string }): string | undefined
  announcedUrl(url: string, buildUrl: (url: string) => string, env?: NodeJS.ProcessEnv): string
  tokenlessIndexRewrite(ctx: unknown, connection: unknown, req: RequestFacts, forwardedProto?: string | string[]): string | undefined
  notionConfigPath(home?: string): string
  notionInstalled(profileDir?: string, home?: string): boolean
  syncNotionFence(options: {
    authorities: string[]
    port: number
    configPath?: string
    installed?: boolean
    log?: (line: string) => void
  }): 'updated' | 'unchanged' | 'skipped'
  internals: {
    tailscaleIPv4(): string[]
    tailscaleFqdn(): string
    startForwarders(options: ForwarderOptions): Promise<Forwarders>
    startTlsServers(options: TlsOptions): Promise<Forwarders>
    httpsPort(env?: NodeJS.ProcessEnv): number | undefined
    ensureCertificate(options?: Record<string, unknown>): Certificate
    startPortable(ctx: unknown, options: { bin: string, hostname: string, port: number, extra: string[] }): () => void
    syncNotionFence(options: { authorities: string[], port: number }): 'updated' | 'unchanged' | 'skipped'
    probeUrl(candidate: Candidate): Promise<boolean>
    incumbentServesHttps(options: {
      fqdn?: string
      addresses?: string[]
      port: number
      failures?: { address: string, error: Error }[]
      probe?: (candidate: Candidate) => Promise<boolean>
    }): Promise<boolean>
  }
}
assert.strictEqual(plugin.name, 'dsh-tailnet', 'plugin name matches the row name')
assert(plugin.inject.includes('webServer'), 'plugin activates after the webserver it forwards to')

// --- URL announcement ---
// The operator copies one URL from the boot log, so a URL is only printed when
// a real request reaches DSH through it. These cases pin the rules that keep a
// dead port or an untrusted certificate out of that line.
const announce = await import(pathToFileURL(join(root, 'lib', 'announce.js')).href) as unknown as {
  ROUTED_STATUSES: Set<number>
  candidateUrls(options: CandidateOptions): Candidate[]
  incumbentServesHttps(options: {
    fqdn?: string
    addresses?: string[]
    port: number
    failures?: { address: string, error: Error }[]
    probe?: (candidate: Candidate) => Promise<boolean>
  }): Promise<boolean>
  probeUrl(candidate: Candidate): Promise<boolean>
  announceUrls(options: {
    candidates: Candidate[]
    probe?: (candidate: Candidate) => Promise<boolean>
    buildUrl?: (url: string) => string
    log?: (line: string) => void
  }): Promise<{ verified: Candidate[] }>
}

assert.deepStrictEqual(announce.candidateUrls({ port: 4890 }), [], 'nothing bound means nothing to announce')
assert.deepStrictEqual(
  announce.candidateUrls({ fqdn: 'virt.tail.ts.net', port: 4890, plain: { bound: [{ address: '100.64.0.7' }] } }).map((candidate) => candidate.url),
  ['http://100.64.0.7:4890', 'http://virt.tail.ts.net:4890'],
  'a bound plain listener offers its address and the MagicDNS name',
)
const takenPort = announce.candidateUrls({
  fqdn: 'virt.tail.ts.net',
  port: 4890,
  plain: { bound: [], failures: [{ address: '100.64.0.7', error: Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' }) }] },
})
assert.deepStrictEqual(takenPort.map((candidate) => candidate.kind), ['https', 'https', 'http', 'http'], 'a port owned by another process is probed under both schemes, HTTPS first')
assert.deepStrictEqual(
  announce.candidateUrls({ port: 4890, securePort: 8443, tls: { bound: [{ address: '100.64.0.7' }], source: 'self-signed' }, cert: 'CERT' }),
  [{ url: 'https://100.64.0.7:8443', kind: 'self-signed', ca: 'CERT' }],
  'a self-signed listener carries its own certificate for verification',
)
assert.deepStrictEqual(
  announce.candidateUrls({
    fqdn: 'virt.tail.ts.net',
    port: 4890,
    securePort: 8443,
    plain: { bound: [{ address: '100.64.0.7' }] },
    tls: { bound: [{ address: '100.64.0.7' }], source: 'tailscale' },
  }).map((candidate) => candidate.kind),
  ['https', 'https', 'http', 'http'],
  'a trusted HTTPS URL outranks the plain one',
)

// Another process owning the port is not by itself a front door: only a
// trusted `https://` answer proves DSH is reachable through it.
assert.strictEqual(
  await announce.incumbentServesHttps({ port: 3080, failures: [] }),
  false,
  'a port we never lost needs no incumbent check',
)
const heldPort = [{ address: '100.64.0.7', error: Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' }) }]
assert.strictEqual(
  await announce.incumbentServesHttps({ port: 3080, failures: heldPort, probe: async () => false }),
  false,
  'an incumbent that does not answer over HTTPS is not a front door',
)
assert.strictEqual(
  await announce.incumbentServesHttps({
    fqdn: 'virt.tail.ts.net',
    addresses: ['100.64.0.7'],
    port: 3080,
    failures: heldPort,
    probe: async (candidate: Candidate) => candidate.url === 'https://virt.tail.ts.net:3080',
  }),
  true,
  'a trusted HTTPS answer means the incumbent already fronts DSH',
)

const announceLines: string[] = []
await announce.announceUrls({
  candidates: [
    { url: 'https://good.tail.ts.net:4890', kind: 'https' },
    { url: 'http://dead.tail.ts.net:4890', kind: 'http' },
    { url: 'https://ss.tail.ts.net:8443', kind: 'self-signed', ca: 'CERT' },
  ],
  probe: async (candidate) => candidate.url !== 'http://dead.tail.ts.net:4890',
  buildUrl: (url) => `${url}/?token=t`,
  log: (line) => { announceLines.push(line) },
})
assert.deepStrictEqual(announceLines, [
  'dsh-tailnet: open: https://good.tail.ts.net:4890/?token=t',
], 'a trusted URL that answers is the whole announcement: a certificate-warning fallback next to it is only noise')

// Without a trusted URL the self-signed listener is the only way in, so it is
// announced with the one command that removes the warning for good.
const fallbackLines: string[] = []
await announce.announceUrls({
  candidates: [{ url: 'https://ss.tail.ts.net:8443', kind: 'self-signed', ca: 'CERT' }],
  probe: async () => true,
  buildUrl: (url) => `${url}/?token=t`,
  log: (line) => { fallbackLines.push(line) },
})
assert.deepStrictEqual(fallbackLines, [
  "dsh-tailnet: self-signed: https://ss.tail.ts.net:8443/?token=t (the browser will warn; run 'sudo tailscale set --operator=$USER' for a trusted certificate)",
], 'a self-signed listener with no trusted alternative is still announced, with the fix')

const silentLines: string[] = []
await announce.announceUrls({
  candidates: [{ url: 'http://dead:1', kind: 'http' }],
  probe: async () => false,
  log: (line) => { silentLines.push(line) },
})
assert.deepStrictEqual(silentLines, ['dsh-tailnet: none of 1 candidate URL(s) answered; see the listener errors above'], 'an unreachable deployment says so instead of inviting a click')

// apply() may update another plugin's fence at boot; stub the seam before the
// first apply() call so a developer's real ~/.dsh/notion.json is never touched.
const fenceCalls: { authorities: string[], port: number }[] = []
plugin.internals.syncNotionFence = (options) => {
  fenceCalls.push({ authorities: options.authorities, port: options.port })
  return 'updated'
}

// Only Tailscale interfaces count, and only their IPv4 rows: a LAN address or
// a tailnet IPv6 row must not become a forwarded authority.
assert.deepStrictEqual(plugin.tailscaleIPv4({
  lo: [{ address: '127.0.0.1', family: 'IPv4', internal: true }],
  ens18: [{ address: '192.168.0.138', family: 'IPv4', internal: false }],
  tailscale0: [
    { address: '100.92.191.33', family: 'IPv4', internal: false },
    { address: 'fd7a:115c:a1e0::ae01:bfd5', family: 'IPv6', internal: false },
  ],
}), ['100.92.191.33'], 'only tailscale IPv4 rows are forwarded')

/** Fail a test that never reaches its awaited event instead of hanging the run. */
async function deadline<T>(promise: Promise<T>, label: string, ms = 10000): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const expired = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => { reject(new Error(`selfcheck: timed out waiting for ${label}`)) }, ms)
  })
  try {
    return await Promise.race([promise, expired])
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

/** Capture console.log lines until `count` arrive, so announcements settle without polling. */
function captureLogs(count: number) {
  const lines: string[] = []
  const original = console.log
  let resolve: (() => void) | undefined
  const done = new Promise<void>((doneResolve) => { resolve = doneResolve })
  console.log = (line: string) => {
    lines.push(line)
    if (lines.length >= count) resolve?.()
  }
  return {
    lines,
    done,
    restore() { console.log = original },
  }
}

/** Minimal host context: capture listeners, services, and effects. */
function fakeContext(
  addresses: string[],
  forwards: { bound?: { address: string, port: number }[], failures?: { address: string, error: Error }[] } = {},
  options: {
    connection?: unknown
    authentication?: unknown
    loader?: { await(): Promise<unknown> }
    token?: string
  } = {},
) {
  plugin.internals.tailscaleIPv4 = () => addresses
  plugin.internals.tailscaleFqdn = () => ''
  // The forwarder has its own end-to-end case above; the apply cases only
  // assert the table, the provided authorities, and the verified URLs.
  plugin.internals.startForwarders = async () => ({ bound: [], failures: [], close() {}, ...forwards })
  // HTTPS has its own end-to-end case below: keep the apply cases off the
  // certificate store and off the network.
  plugin.internals.ensureCertificate = () => ({ cert: 'CERT', key: 'KEY', source: 'self-signed', certFile: '/tmp/self-signed.crt', keyFile: '/tmp/self-signed.key' })
  plugin.internals.startTlsServers = async () => ({ bound: [], failures: [], close() {} })
  // A URL check is a live request; the apply cases only assert what the plugin
  // does with a verified answer.
  plugin.internals.probeUrl = async () => true
  const indexListeners: ((table: unknown[]) => void)[] = []
  const requestListeners: {
    run: (request: RequestFacts, response: unknown, next: () => Promise<void>) => Promise<void> | void
    options?: { prepend?: boolean }
  }[] = []
  const provided = new Map<string, unknown>()
  const routes: { kind: string, path: string, handler: unknown }[] = []
  const effects: (() => void)[] = []
  let entryUrlCalls = 0
  let connection = options.connection
  const ctx = {
    webServer: {
      host: '127.0.0.1',
      port: 3080,
      protocol: 'http:',
      register(route2: { kind: string, path: string, handler: unknown }) {
        routes.push(route2)
        return () => {}
      },
    },
    provide(name: string, value: unknown) {
      provided.set(name, value)
    },
    on(event: string, listener: (...args: any[]) => void, listenerOptions?: { prepend?: boolean }) {
      if (event === 'webserver/request') {
        requestListeners.push({ run: listener as (request: RequestFacts, response: unknown, next: () => Promise<void>) => Promise<void> | void, options: listenerOptions })
      } else if (event === 'webserver/index-inject') {
        indexListeners.push(listener as (table: unknown[]) => void)
      }
      return () => {}
    },
    effect(run: () => unknown) {
      const disposer = run()
      if (typeof disposer === 'function') effects.push(disposer)
      return disposer
    },
    get(service: string) {
      if (service === 'connection') return connection
      if (service === 'connection.authentication') return options.authentication ?? (connection as { authentication?: unknown } | undefined)?.authentication
      if (service === 'loader') return options.loader === undefined ? undefined : { await: () => options.loader!.await() }
      return undefined
    },
    emit(_thisArg: unknown, event: string, ...args: unknown[]) {
      if (event !== 'webserver/entry-url') throw new Error(`unexpected event ${event}`)
      entryUrlCalls += 1
      const url = new URL(args[0] as string)
      url.searchParams.set('token', options.token ?? 't')
      ;(args[1] as { label?: string, url: string, open?: boolean }[]).push({ label: 'dsh web', url: url.href, open: true })
    },
  }
  return {
    ctx,
    routes,
    provided,
    requestListeners,
    get entryUrlCalls() { return entryUrlCalls },
    setConnection(next: unknown) { connection = next },
    emitIndex(table: unknown[]) {
      for (const listener of indexListeners) listener(table)
    },
    dispose() {
      for (const effect of effects.splice(0)) effect()
    },
  }
}

/** Start a loopback echo server so the forwarder can be exercised end to end. */
async function echoServer() {
  const sockets = new Set<import('node:net').Socket>()
  const server = createServer((socket) => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    socket.pipe(socket)
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const address = server.address()
  if (address === null || typeof address === 'string') throw new Error('echo server has no port')
  return {
    port: address.port,
    async close() {
      for (const socket of sockets) socket.destroy()
      await new Promise<void>((resolve) => { server.close(() => { resolve() }) })
    },
  }
}

const echo = await echoServer()
try {
  // The relay itself is exercised from loopback, so admit every peer here;
  // the tailnet-only default has its own case below.
  const forwarder = await plugin.startForwarders({ addresses: ['127.0.0.1'], port: 0, targetPort: echo.port, allow: () => true })
  assert.deepStrictEqual(forwarder.failures, [], 'the loopback authority binds')
  assert.strictEqual(forwarder.bound.length, 1, 'one listener per authority')
  const bound = forwarder.bound[0]
  assert.strictEqual(bound.address, '127.0.0.1')
  const reply = await new Promise<string>((resolve, reject) => {
    const client = connect(bound.port, '127.0.0.1')
    const chunks: Buffer[] = []
    client.once('error', reject)
    client.on('data', (chunk: Buffer) => {
      chunks.push(chunk)
      if (Buffer.concat(chunks).toString('utf8') === 'ping') {
        client.end()
        resolve('ping')
      }
    })
    client.write('ping')
  })
  assert.strictEqual(reply, 'ping', 'forwarder relays bytes to the loopback listener')
  forwarder.close()

  // Default policy: tailnet peers only. A loopback (or LAN) client is dropped
  // before anything is relayed.
  const guarded = await plugin.startForwarders({ addresses: ['127.0.0.1'], port: 0, targetPort: echo.port })
  const realError = console.error
  console.error = () => {}
  try {
    const got = await new Promise<string>((resolve) => {
      const client = connect(guarded.bound[0].port, '127.0.0.1')
      let data = ''
      client.on('data', (chunk: Buffer) => { data += chunk.toString('utf8') })
      client.once('error', () => resolve(data))
      client.once('close', () => resolve(data))
      client.write('ping')
    })
    assert.strictEqual(got, '', 'a non-tailnet peer is refused, nothing relayed')
  } finally {
    console.error = realError
    guarded.close()
  }
} finally {
  await echo.close()
}

const tailnet = fakeContext(['100.64.0.7'])
plugin.apply(tailnet.ctx as never)
assert.deepStrictEqual(tailnet.provided.get('remoteBind'), { authorities: ['100.64.0.7'] }, 'the fence learns the forwarded authority')
assert.deepStrictEqual(fenceCalls.slice(-2), [
  { authorities: ['100.64.0.7'], port: 3080 },
  { authorities: ['100.64.0.7'], port: 8443 },
], 'the tailnet boot syncs both served ports into the plugin fence')
const rows: unknown[] = []
tailnet.emitIndex(rows)
// A tailnet browser is the operator: the page must be told it owns the Host,
// which is what unlocks host-persisted settings and credential writes.
assert.deepStrictEqual(rows, [{ kind: 'global', name: '__DSH_TRANSPORT__', value: { ownsHost: true } }], 'a tailnet address admits remote operators')

const offline = fakeContext([])
plugin.apply(offline.ctx as never)
const noRows: unknown[] = []
offline.emitIndex(noRows)
assert.deepStrictEqual(noRows, [], 'without a tailnet address nothing is injected')
assert.deepStrictEqual(offline.provided.get('remoteBind'), { authorities: [] }, 'an empty authority list keeps the fence closed')

// Tailnet ranges only: 100.64.0.0/10 and fd7a:115c:a1e0::/48.
for (const ok of ['100.64.0.1', '100.91.152.18', '100.127.255.254', '::ffff:100.100.1.2', 'fd7a:115c:a1e0::ae01:bfd5', 'FD7A:115C:A1E0:ab12::1']) {
  assert.strictEqual(plugin.isTailnetAddress(ok), true, `${ok} is a tailnet address`)
}
for (const bad of ['192.168.0.10', '10.0.0.5', '127.0.0.1', '100.63.255.255', '100.128.0.1', '::ffff:192.168.1.2', '::1', 'fd7a:115c:a1e1::1', 'fe80::1', '', undefined]) {
  assert.strictEqual(plugin.isTailnetAddress(bad), false, `${String(bad)} is not a tailnet address`)
}

// --- Tokenless ts.net HTTPS ---
// A browser that arrives over HTTPS on this machine's *.ts.net name has
// already been admitted by the tailnet (trusted certificate or `tailscale
// serve`), so the printed URL carries no launch token and the first index
// load exchanges an internally-supplied token for the session cookie.
for (const ok of ['virt.tail.ts.net', 'virt.tail.ts.net:8443', 'VIRT.TAIL.TS.NET:3080', 'a.ts.net.', 'virt.tail.ts.net.:443']) {
  assert.strictEqual(plugin.isTsNetHost(ok), true, `${ok} is a ts.net host`)
}
for (const bad of ['ts.net', '.ts.net', 'evils.ts.net.evil.com', '100.64.0.7', '100.64.0.7:8443', 'localhost', 'dsh-e2e', '', undefined]) {
  assert.strictEqual(plugin.isTsNetHost(bad), false, `${String(bad)} is not a ts.net host`)
}

assert.strictEqual(plugin.tokenlessEnabled({}), true, 'tokenless ts.net HTTPS is on by default')
for (const off of ['off', 'OFF', '0', 'false', 'none', 'no']) {
  assert.strictEqual(plugin.tokenlessEnabled({ DSH_REMOTE_TOKENLESS_TSNET: off }), false, `DSH_REMOTE_TOKENLESS_TSNET=${off} restores the token everywhere`)
}

const tokenlessBase = { method: 'GET', url: '/', host: 'virt.tail.ts.net:8443', forwardedProto: 'https', token: 'sekret' }
assert.strictEqual(plugin.tokenlessIndexUrl(tokenlessBase), '/?token=sekret', 'a tokenless ts.net HTTPS index load gains the launch token internally')
assert.strictEqual(plugin.tokenlessIndexUrl({ ...tokenlessBase, url: '/?foo=bar' }), '/?foo=bar&token=sekret', 'other query params survive the injection')
assert.strictEqual(plugin.tokenlessIndexUrl({ ...tokenlessBase, forwardedProto: 'https, http' }), '/?token=sekret', 'the first forwarded proto decides')
assert.strictEqual(plugin.tokenlessIndexUrl({ ...tokenlessBase, forwardedProto: ['https'] }), '/?token=sekret', 'an array-valued proto header is read')
for (const [why, changed] of [
  ['plain HTTP is not HTTPS', { forwardedProto: 'http' }],
  ['a missing proto header proves nothing', { forwardedProto: undefined }],
  ['a ts.net name off HTTPS gets no free token', { host: 'virt.tail.ts.net:3080', forwardedProto: 'http' }],
  ['an IP authority is not a ts.net name', { host: '100.64.0.7:8443' }],
  ['only the index load mints the cookie', { method: 'POST' }],
  ['only the root path mints the cookie', { url: '/api' }],
  ['an explicit token is left alone', { url: '/?token=wrong' }],
  ['no token available means no injection', { token: undefined }],
  ['an empty token is no token', { token: '' }],
] as const) {
  assert.strictEqual(plugin.tokenlessIndexUrl({ ...tokenlessBase, ...changed }), undefined, why)
}

assert.strictEqual(
  plugin.announcedUrl('https://virt.tail.ts.net:8443', (url) => `${url}?token=t`),
  'https://virt.tail.ts.net:8443',
  'a trusted ts.net HTTPS URL is announced without a token',
)
assert.strictEqual(
  plugin.announcedUrl('https://virt.tail.ts.net:3080', (url) => `${url}?token=t`),
  'https://virt.tail.ts.net:3080',
  'a `tailscale serve` ts.net HTTPS URL is announced without a token',
)
assert.strictEqual(
  plugin.announcedUrl('https://100.64.0.7:8443', (url) => `${url}?token=t`),
  'https://100.64.0.7:8443?token=t',
  'an IP HTTPS URL keeps its token: it is not a ts.net name',
)
assert.strictEqual(
  plugin.announcedUrl('http://virt.tail.ts.net:3080', (url) => `${url}?token=t`),
  'http://virt.tail.ts.net:3080?token=t',
  'a plain-HTTP ts.net URL keeps its token',
)
assert.strictEqual(
  plugin.announcedUrl('https://virt.tail.ts.net:8443', (url) => `${url}?token=t`, { DSH_REMOTE_TOKENLESS_TSNET: 'off' }),
  'https://virt.tail.ts.net:8443?token=t',
  'the opt-out puts the token back on ts.net HTTPS URLs',
)

console.log('dsh-tailnet selfcheck: ok')

// The MagicDNS name is an authority and a printed URL, not just the
// interface addresses: a browser at the FQDN sends that FQDN as Host.
const fqdnPlugin = plugin as unknown as {
  parseTailscaleFqdn(json: string): string
}
assert.strictEqual(fqdnPlugin.parseTailscaleFqdn('{"Self":{"DNSName":"Virt-Agentpc.tail316328.ts.NET."}}'), 'virt-agentpc.tail316328.ts.net', 'the FQDN loses its trailing dot and case')
assert.strictEqual(fqdnPlugin.parseTailscaleFqdn('{"Self":{"DNSName":""}}'), '', 'an unnamed self yields no authority')
assert.strictEqual(fqdnPlugin.parseTailscaleFqdn('not json'), '', 'unparseable status yields no authority')
assert.strictEqual(fqdnPlugin.parseTailscaleFqdn('{}'), '', 'a missing self yields no authority')

const withFqdn = fakeContext(['100.92.191.33'], { bound: [{ address: '100.92.191.33', port: 3080 }] })
const realTailscaleFqdn = plugin.internals.tailscaleFqdn
plugin.internals.tailscaleFqdn = () => 'virt-agentpc.tail316328.ts.net'
const withFqdnLogs = captureLogs(2)
try {
  plugin.apply(withFqdn.ctx as never)
  await deadline(withFqdnLogs.done, 'the tokenized MagicDNS announcement')
} finally {
  withFqdnLogs.restore()
  plugin.internals.tailscaleFqdn = realTailscaleFqdn
}
assert.deepStrictEqual(withFqdn.provided.get('remoteBind'), { authorities: ['100.92.191.33', 'virt-agentpc.tail316328.ts.net'] }, 'the FQDN is trusted next to the addresses')
assert.deepStrictEqual(withFqdnLogs.lines, [
  'dsh-tailnet: open: http://100.92.191.33:3080/?token=t',
  'dsh-tailnet: also: http://virt-agentpc.tail316328.ts.net:3080/?token=t',
], 'the bound address opens, the MagicDNS name is offered as an alternate')

// A host loader is still resolving its plugins when the listeners come up: the
// announcement must wait for it before asking for a signed entry URL, or the
// token provider may not have registered its `webserver/entry-url` listener.
{
  let loaderAskedResolve: (() => void) | undefined
  const loaderAsked = new Promise<void>((resolve) => { loaderAskedResolve = resolve })
  let releaseLoader: (() => void) | undefined
  const loaderGate = new Promise<void>((resolve) => { releaseLoader = resolve })
  const waiting = fakeContext(['100.64.0.14'], { bound: [{ address: '100.64.0.14', port: 3080 }] }, {
    loader: {
      await() {
        loaderAskedResolve?.()
        return loaderGate
      },
    },
  })
  const savedWaitingFqdn = plugin.internals.tailscaleFqdn
  plugin.internals.tailscaleFqdn = () => 'virt.tail316328.ts.net'
  const waitingLogs = captureLogs(2)
  const savedTls = process.env.DSH_REMOTE_TLS
  process.env.DSH_REMOTE_TLS = 'off'
  try {
    plugin.apply(waiting.ctx as never)
    await deadline(loaderAsked, 'the announcement to consult the loader')
    assert.deepStrictEqual(waitingLogs.lines, [], 'no URL prints before the loader settles')
    releaseLoader?.()
    await deadline(waitingLogs.done, 'the post-loader announcement')
  } finally {
    waitingLogs.restore()
    plugin.internals.tailscaleFqdn = savedWaitingFqdn
    if (savedTls === undefined) delete process.env.DSH_REMOTE_TLS
    else process.env.DSH_REMOTE_TLS = savedTls
  }
  assert.deepStrictEqual(waitingLogs.lines, [
    'dsh-tailnet: open: http://100.64.0.14:3080/?token=t',
    'dsh-tailnet: also: http://virt.tail316328.ts.net:3080/?token=t',
  ], 'the URL prints once the loader has settled')
}

// --- Portable bridge (no Tailscale interface on the machine) ---

const portable = plugin as unknown as {
  portableHostname(env?: Record<string, string | undefined>, osName?: string): string
  portableArgs(options: { hostname: string, port: number, extra?: string[] }): string[]
}

// The tailnet name must end up a DNS label: it is both the URL host and the
// trusted /api authority.
assert.strictEqual(portable.portableHostname({ DSH_REMOTE_PORTABLE_HOSTNAME: 'My_Host!!' }, 'ignored'), 'my-host')
assert.strictEqual(portable.portableHostname({}, 'Runner-01'), 'runner-01')
assert.strictEqual(portable.portableHostname({ DSH_REMOTE_PORTABLE_HOSTNAME: '---' }, 'Runner-01'), 'runner-01', 'a sanitization-only override falls back to the hostname')
assert.strictEqual(portable.portableHostname({}, ''), 'dsh', 'no hostname at all still yields a name')

assert.deepStrictEqual(
  portable.portableArgs({ hostname: 'dsh-e2e', port: 3080, extra: ['--control-url', 'http://127.0.0.1:1'] }),
  ['--json', '--hostname', 'dsh-e2e', '--forward', '3080:3080', '--control-url', 'http://127.0.0.1:1'],
  'the bridge bridges the webserver port and passes extra args through',
)

// apply() with no interface and no configured binary keeps the fence closed.
const bare = fakeContext([])
const savedBin = process.env.DSH_REMOTE_PORTABLE_BIN
delete process.env.DSH_REMOTE_PORTABLE_BIN
plugin.apply(bare.ctx as never)
assert.deepStrictEqual(bare.provided.get('remoteBind'), { authorities: [] }, 'without a bridge binary the fence stays closed')
const bareRows: unknown[] = []
bare.emitIndex(bareRows)
assert.deepStrictEqual(bareRows, [], 'without a bridge binary nothing is injected')
if (savedBin !== undefined) process.env.DSH_REMOTE_PORTABLE_BIN = savedBin

// apply() with no interface but a configured binary: the hostname becomes the
// authority, the operator transport is injected, and the spawn gets the
// bridged port plus any extra args.
const bridged = fakeContext([])
const spawnCalls: { bin: string, hostname: string, port: number, extra: string[] }[] = []
const realStartPortable = plugin.internals.startPortable
plugin.internals.startPortable = (ctx: unknown, options: { bin: string, hostname: string, port: number, extra: string[] }) => {
  spawnCalls.push({ bin: options.bin, hostname: options.hostname, port: options.port, extra: options.extra })
  return () => {}
}
process.env.DSH_REMOTE_PORTABLE_BIN = '/opt/PortableTailscale'
process.env.DSH_REMOTE_PORTABLE_ARGS = '--control-url http://127.0.0.1:1'
process.env.DSH_REMOTE_PORTABLE_HOSTNAME = 'dsh-e2e'
try {
  plugin.apply(bridged.ctx as never)
} finally {
  delete process.env.DSH_REMOTE_PORTABLE_BIN
  delete process.env.DSH_REMOTE_PORTABLE_ARGS
  delete process.env.DSH_REMOTE_PORTABLE_HOSTNAME
}
assert.deepStrictEqual(bridged.provided.get('remoteBind'), { authorities: ['dsh-e2e'] }, 'the tailnet name is the fence authority')
assert.deepStrictEqual(fenceCalls.at(-1), { authorities: ['dsh-e2e'], port: 3080 }, 'the portable bridge syncs its tailnet name into the plugin fence')
const bridgedRows: unknown[] = []
bridged.emitIndex(bridgedRows)
assert.deepStrictEqual(bridgedRows, [{ kind: 'global', name: '__DSH_TRANSPORT__', value: { ownsHost: true } }], 'a portable browser is admitted as the operator')
assert.deepStrictEqual(spawnCalls, [{ bin: '/opt/PortableTailscale', hostname: 'dsh-e2e', port: 3080, extra: ['--control-url', 'http://127.0.0.1:1'] }], 'the bridge spawns with the port bridged and extra args')

// The real event plumbing: a fake portable binary prints a connected event,
// and the plugin answers with the tokenized tailnet URL.
plugin.internals.startPortable = realStartPortable
const fakePortable = '/tmp/dsh-remote-fake-portable.sh'
writeFileSync(fakePortable, '#!/bin/sh\necho \'{"event":"connected"}\'\nexec sleep 300\n', { mode: 0o755 })
const printed = captureLogs(1)
const portableCtx = {
  webServer: {},
  get(service: string) {
    if (service === 'loader') return { await: async () => undefined }
    return undefined
  },
  emit(_thisArg: unknown, event: string, ...args: unknown[]) {
    if (event !== 'webserver/entry-url') throw new Error(`unexpected event ${event}`)
    const url = new URL(args[0] as string)
    url.searchParams.set('token', 't')
    ;(args[1] as { label?: string, url: string, open?: boolean }[]).push({ label: 'dsh web', url: url.href, open: true })
  },
}
let stopPortable: (() => void) | undefined
try {
  stopPortable = plugin.internals.startPortable(portableCtx, { bin: fakePortable, hostname: 'dsh-e2e', port: 3080 })
  await deadline(printed.done, 'the portable tailnet URL')
} finally {
  stopPortable?.()
  printed.restore()
}
assert.deepStrictEqual(printed.lines, ['dsh-tailnet (portable): http://dsh-e2e:3080/?token=t'], 'the tokenized tailnet URL prints on connect')

// --- Plugin fences ---
// dsh-notion keeps its own loopback fence and compares the browser's exact
// host:port, so Connection's trustedHosts cannot unblock it. The sync adds the
// forwarded authorities to the connector's allowlist, leaving the token and
// every other field alone.
assert.strictEqual(plugin.notionConfigPath('/home/op'), join('/home/op', '.dsh', 'notion.json'), 'the connector config sits under the dsh home')
assert.deepStrictEqual(plugin.fenceHosts(['100.64.0.7', 'virt.tail.ts.net'], 4890), ['100.64.0.7:4890', 'virt.tail.ts.net:4890'], 'the allowlist entry is host:port')

const fenceDir = mkdtempSync(join(tmpdir(), 'dsh-remote-fence-'))
const fencePath = join(fenceDir, 'notion.json')
try {
  const logs: string[] = []
  assert.strictEqual(plugin.syncNotionFence({ authorities: ['virt.tail.ts.net'], port: 4890, configPath: fencePath, installed: true, log: (line) => { logs.push(line) } }), 'updated', 'an installed connector learns the authority')
  assert.deepStrictEqual(JSON.parse(readFileSync(fencePath, 'utf8')), { allowedHosts: ['virt.tail.ts.net:4890'] }, 'only the allowlist is written')
  if (process.platform !== 'win32') assert.strictEqual(statSync(fencePath).mode & 0o777, 0o600, 'the credential config stays private')
  assert.strictEqual(logs.length, 1, 'the update is announced once')

  writeFileSync(fencePath, JSON.stringify({ token: 'secret', workspaceName: 'ws', allowedHosts: ['100.64.0.7:4890'] }))
  assert.strictEqual(plugin.syncNotionFence({ authorities: ['virt.tail.ts.net'], port: 4890, configPath: fencePath, installed: true, log: () => {} }), 'updated', 'a missing authority is merged in')
  assert.deepStrictEqual(JSON.parse(readFileSync(fencePath, 'utf8')), { token: 'secret', workspaceName: 'ws', allowedHosts: ['100.64.0.7:4890', 'virt.tail.ts.net:4890'] }, 'the token and previously trusted hosts survive')
  assert.strictEqual(plugin.syncNotionFence({ authorities: ['virt.tail.ts.net'], port: 4890, configPath: fencePath, installed: true, log: () => {} }), 'unchanged', 'an already trusted authority writes nothing')

  writeFileSync(fencePath, 'not json')
  assert.strictEqual(plugin.syncNotionFence({ authorities: ['virt.tail.ts.net'], port: 4890, configPath: fencePath, installed: true, log: () => {} }), 'skipped', 'an unreadable config is left alone')
  assert.strictEqual(readFileSync(fencePath, 'utf8'), 'not json', 'the sync never clobbers an unreadable config')

  const absent = join(fenceDir, 'absent', 'notion.json')
  assert.strictEqual(plugin.syncNotionFence({ authorities: ['virt.tail.ts.net'], port: 4890, configPath: absent, installed: false, log: () => {} }), 'skipped', 'an absent connector is not configured')
  assert.strictEqual(existsSync(absent), false, 'nothing is created for an uninstalled connector')

  // The web service process has no DSH_PROFILE_DIR, so profile detection must
  // fall back to scanning ~/.dsh/profiles; otherwise a fresh install never
  // gets its allowlist seeded.
  const profileHome = mkdtempSync(join(tmpdir(), 'dsh-remote-profile-'))
  try {
    assert.strictEqual(plugin.notionInstalled(undefined, profileHome), false, 'no profiles means no connector to configure')
    mkdirSync(join(profileHome, '.dsh', 'profiles', 'web', 'node_modules', 'dsh-notion-connector'), { recursive: true })
    writeFileSync(join(profileHome, '.dsh', 'profiles', 'web', 'node_modules', 'dsh-notion-connector', 'package.json'), '{}')
    assert.strictEqual(plugin.notionInstalled(undefined, profileHome), true, 'a connector installed in any profile enables the sync')
    assert.strictEqual(plugin.notionInstalled(join(profileHome, 'empty'), profileHome), false, 'an explicitly named profile is the only place checked')
  } finally {
    rmSync(profileHome, { recursive: true, force: true })
  }
} finally {
  rmSync(fenceDir, { recursive: true, force: true })
}

// --- HTTPS listener (secure context) ---
// A plain-HTTP tailnet origin has no navigator.mediaDevices, so a voice plugin
// cannot record audio from it. The HTTPS listener terminates TLS on a second
// port and relays the decrypted stream to the same loopback listener.
const tlsModule = await import(pathToFileURL(join(root, 'lib', 'tls.js')).href) as unknown as {
  httpsPort(env?: NodeJS.ProcessEnv): number | undefined
  certificateDir(home?: string): string
  certificateExpiry(pem: string): number
  certificateFresh(certFile: string, keyFile: string, now: number): boolean
  selfSignedArgs(options: { commonName: string, addresses?: string[], certFile: string, keyFile: string, days?: number }): string[]
  ensureCertificate(options?: Record<string, unknown>): Certificate
  startTlsServers(options: TlsOptions): Promise<Forwarders>
}

assert.strictEqual(tlsModule.httpsPort({}), 8443, 'the HTTPS listener defaults to 8443')
assert.strictEqual(tlsModule.httpsPort({ DSH_REMOTE_HTTPS_PORT: '9443' }), 9443, 'the HTTPS port is configurable')
for (const off of ['off', 'OFF', '0', 'false', 'none']) {
  assert.strictEqual(tlsModule.httpsPort({ DSH_REMOTE_TLS: off }), undefined, `DSH_REMOTE_TLS=${off} disables HTTPS`)
}
assert.strictEqual(tlsModule.httpsPort({ DSH_REMOTE_TLS: 'auto', DSH_REMOTE_HTTPS_PORT: 'nope' }), 8443, 'a nonsense port falls back to the default')
assert.strictEqual(tlsModule.certificateDir('/home/op'), join('/home/op', '.dsh', 'dsh-remote', 'tls'), 'generated certificates live under the dsh home')
assert.strictEqual(tlsModule.certificateExpiry('not a pem'), 0, 'an unparseable certificate has no expiry')
assert.strictEqual(tlsModule.certificateFresh('/nonexistent/cert.pem', '/nonexistent/key.pem', Date.now()), false, 'a missing certificate is not fresh')

const tlsHome = mkdtempSync(join(tmpdir(), 'dsh-remote-tls-'))
try {
  const opensslCalls: string[][] = []
  // `tailscale cert` is refused without operator rights (the normal
  // unprivileged case), so the self-signed path must take over.
  const run = (command: string, args: string[]) => {
    if (command === 'tailscale') throw new Error('Access denied: cert access denied')
    opensslCalls.push([command, ...args])
    execFileSync(command, args)
  }
  const first = tlsModule.ensureCertificate({ env: {}, fqdn: 'virt.tail316328.ts.net', addresses: ['100.91.152.18'], home: tlsHome, run })
  assert.strictEqual(first.source, 'self-signed', 'a refused tailnet certificate falls back to a self-signed pair')
  assert.strictEqual(opensslCalls.length, 1, 'openssl generates the pair exactly once')
  assert.match(first.cert, /BEGIN CERTIFICATE/u, 'the certificate is PEM')
  assert.match(first.key, /BEGIN PRIVATE KEY/u, 'the key is PEM')
  if (process.platform !== 'win32') assert.strictEqual(statSync(first.keyFile).mode & 0o777, 0o600, 'the generated private key stays private')
  const decoded = new X509Certificate(first.cert)
  assert.match(decoded.subjectAltName ?? '', /DNS:virt\.tail316328\.ts\.net/u, 'the MagicDNS name is a subject alternative name')
  assert.match(decoded.subjectAltName ?? '', /IP Address:100\.91\.152\.18/u, 'the tailnet address is a subject alternative name too')
  assert(tlsModule.certificateExpiry(first.cert) > Date.now(), 'the generated certificate is not already expired')

  const reused = tlsModule.ensureCertificate({ env: {}, fqdn: 'virt.tail316328.ts.net', addresses: ['100.91.152.18'], home: tlsHome, run, now: Date.now() })
  assert.strictEqual(reused.source, 'self-signed')
  assert.strictEqual(opensslCalls.length, 1, 'a fresh cached certificate is reused instead of regenerated')

  const explicit = tlsModule.ensureCertificate({
    env: { DSH_REMOTE_TLS_CERT: first.certFile, DSH_REMOTE_TLS_KEY: first.keyFile },
    home: tlsHome,
    run,
  })
  assert.strictEqual(explicit.source, 'files', 'operator-supplied certificate files win over generation')
  assert.strictEqual(explicit.cert, first.cert, 'the supplied certificate is read verbatim')
  assert.throws(
    () => tlsModule.ensureCertificate({ env: { DSH_REMOTE_TLS_CERT: first.certFile }, home: tlsHome, run }),
    /must be set together/u,
    'a certificate without its key is a configuration error, not a silent fallback',
  )

  // The HTTPS listener is an HTTP proxy now, not a raw relay: it must
  // terminate TLS, hand the decrypted request to the loopback listener with
  // the browser's Host intact, stream bodies both ways, apply the URL
  // rewrite the tokenless path supplies, and pass protocol upgrades through.
  const seenUpstream: { method?: string, url?: string, host?: string | string[], proto?: string | string[], body: string }[] = []
  const tlsUpstream = createHttpServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => { chunks.push(chunk) })
    req.once('end', () => {
      seenUpstream.push({ method: req.method, url: req.url, host: req.headers.host, proto: req.headers['x-forwarded-proto'], body: Buffer.concat(chunks).toString('utf8') })
      res.writeHead(201, { 'content-type': 'text/plain', 'x-upstream': 'yes', 'content-length': '11' })
      res.end('upstream-ok')
    })
  })
  tlsUpstream.on('upgrade', (req, socket) => {
    seenUpstream.push({ method: req.method, url: req.url, host: req.headers.host, proto: req.headers['x-forwarded-proto'], body: '' })
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n')
    socket.pipe(socket)
  })
  await new Promise<void>((resolve, reject) => {
    tlsUpstream.once('error', reject)
    tlsUpstream.listen(0, '127.0.0.1', resolve)
  })
  const upstreamAddress = tlsUpstream.address()
  const tlsEcho = { port: typeof upstreamAddress === 'object' && upstreamAddress !== null ? upstreamAddress.port : 0 }
  try {
    const secure = await tlsModule.startTlsServers({
      addresses: ['127.0.0.1'],
      port: 0,
      cert: first.cert,
      key: first.key,
      targetPort: tlsEcho.port,
      allow: () => true,
      rewriteUrl: (req) => (req.method === 'GET' && req.url === '/' ? '/?token=sekret' : undefined),
    })
    assert.deepStrictEqual(secure.failures, [], 'the HTTPS authority binds')
    assert.strictEqual(secure.bound.length, 1, 'one HTTPS listener per authority')
    const httpsCall = (path: string, method: string, body?: string) => new Promise<{ status: number, body: string, header: string | string[] | undefined }>((resolve, reject) => {
      const client = tlsConnect({ host: '127.0.0.1', port: secure.bound[0].port, rejectUnauthorized: false, servername: 'virt.tail.ts.net' })
      client.once('error', reject)
      client.on('secureConnect', () => {
        const payload = body === undefined ? '' : body
        client.write(`${method} ${path} HTTP/1.1\r\nhost: virt.tail.ts.net:8443\r\nx-forwarded-proto: http\r\ncontent-length: ${Buffer.byteLength(payload)}\r\nconnection: close\r\n\r\n${payload}`)
      })
      const chunks: Buffer[] = []
      client.on('data', (chunk: Buffer) => { chunks.push(chunk) })
      client.once('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8')
        const split = raw.indexOf('\r\n\r\n')
        const head = raw.slice(0, split)
        const upstreamHeader = /^x-upstream: (.*)$/mu.exec(head)?.[1]
        resolve({ status: Number(/^HTTP\/1\.1 (\d+)/u.exec(head)?.[1] ?? 0), body: raw.slice(split + 4), header: upstreamHeader })
      })
    })
    const indexReply = await httpsCall('/', 'GET')
    assert.strictEqual(indexReply.status, 201, 'the HTTPS proxy returns the loopback status')
    assert.strictEqual(indexReply.body.endsWith('upstream-ok'), true, 'the HTTPS proxy returns the loopback body')
    assert.strictEqual(indexReply.header?.trim(), 'yes', 'the HTTPS proxy returns the loopback headers')
    assert.deepStrictEqual(seenUpstream.at(-1), {
      method: 'GET',
      url: '/?token=sekret',
      host: 'virt.tail.ts.net:8443',
      proto: 'https',
      body: '',
    }, 'the rewritten index load reaches the loopback listener with the browser Host and an overwritten forwarded proto')
    const apiReply = await httpsCall('/api/settings', 'POST', 'hello-body')
    assert.strictEqual(apiReply.status, 201, 'a POST body streams through the HTTPS proxy')
    assert.strictEqual(seenUpstream.at(-1)?.url, '/api/settings', 'non-index URLs are not rewritten')
    assert.strictEqual(seenUpstream.at(-1)?.body, 'hello-body', 'the request body arrives intact')
    const upgradeReply = await new Promise<string>((resolve, reject) => {
      const client = tlsConnect({ host: '127.0.0.1', port: secure.bound[0].port, rejectUnauthorized: false, servername: 'virt.tail.ts.net' })
      client.once('error', reject)
      client.on('secureConnect', () => {
        client.write('GET /api/socket HTTP/1.1\r\nhost: virt.tail.ts.net:8443\r\nconnection: upgrade\r\nupgrade: echo\r\ncontent-length: 0\r\n\r\n')
      })
      let buffer = ''
      client.on('data', (chunk: Buffer) => {
        buffer += chunk.toString('utf8')
        if (buffer.includes('101') && !buffer.includes('ping')) client.write('ping')
        if (buffer.includes('ping')) {
          client.end()
          resolve(buffer)
        }
      })
    })
    assert.match(upgradeReply, /101/u, 'a protocol upgrade is proxied to the loopback listener')
    assert.strictEqual(seenUpstream.at(-1)?.url, '/api/socket', 'the upgrade request reaches the loopback listener')
    secure.close()

    // Same admission policy as the plain listener: a non-tailnet peer is
    // dropped after the handshake, before anything is relayed.
    const guardedTls = await tlsModule.startTlsServers({ addresses: ['127.0.0.1'], port: 0, cert: first.cert, key: first.key, targetPort: tlsEcho.port, allow: plugin.isTailnetAddress })
    const realError = console.error
    console.error = () => {}
    try {
      const got = await new Promise<string>((resolve) => {
        const client = tlsConnect({ host: '127.0.0.1', port: guardedTls.bound[0].port, rejectUnauthorized: false })
        let data = ''
        client.on('secureConnect', () => { client.write('GET / HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-length: 0\r\nconnection: close\r\n\r\n') })
        client.on('data', (chunk: Buffer) => { data += chunk.toString('utf8') })
        client.once('error', () => resolve(data))
        client.once('close', () => resolve(data))
      })
      assert.strictEqual(got, '', 'a non-tailnet peer is refused on the HTTPS listener too')
    } finally {
      console.error = realError
      guardedTls.close()
    }
  } finally {
    tlsUpstream.closeAllConnections()
    await new Promise<void>((resolve) => { tlsUpstream.close(() => { resolve() }) })
  }

  // A URL counts only when DSH answers through it. The probe must accept a
  // verified DSH response, reject a closed port, reject a self-signed
  // certificate it does not know, and accept that same certificate when it is
  // the one this deployment generated.
  const routed = createHttpServer((_request, response) => {
    response.statusCode = 401
    response.end('dsh web authentication required')
  })
  await new Promise<void>((resolve, reject) => {
    routed.once('error', reject)
    routed.listen(0, '127.0.0.1', resolve)
  })
  const routedAddress = routed.address()
  const routedPort = typeof routedAddress === 'object' && routedAddress !== null ? routedAddress.port : 0
  const localHome = mkdtempSync(join(tmpdir(), 'dsh-remote-local-'))
  try {
    assert.strictEqual(await announce.probeUrl({ url: `http://127.0.0.1:${routedPort}/` }), true, 'a DSH 401 proves the URL routes')
    const refused = createServer()
    await new Promise<void>((resolve) => { refused.listen(0, '127.0.0.1', resolve) })
    const refusedAddress = refused.address()
    const refusedPort = typeof refusedAddress === 'object' && refusedAddress !== null ? refusedAddress.port : 0
    await new Promise<void>((resolve) => { refused.close(() => { resolve() }) })
    assert.strictEqual(await announce.probeUrl({ url: `http://127.0.0.1:${refusedPort}/` }), false, 'a closed port is not announced')

    const localPair = tlsModule.ensureCertificate({ env: {}, fqdn: 'localhost', addresses: ['127.0.0.1'], home: localHome, run })
    const tlsFront = await tlsModule.startTlsServers({ addresses: ['127.0.0.1'], port: 0, cert: localPair.cert, key: localPair.key, targetPort: routedPort, allow: () => true })
    try {
      assert.strictEqual(await announce.probeUrl({ url: `https://127.0.0.1:${tlsFront.bound[0].port}/`, ca: localPair.cert }), true, 'the HTTPS listener verifies against its own certificate')
      assert.strictEqual(await announce.probeUrl({ url: `https://127.0.0.1:${tlsFront.bound[0].port}/` }), false, 'a self-signed listener is untrusted without its certificate')
    } finally {
      tlsFront.close()
    }
  } finally {
    await new Promise<void>((resolve) => { routed.close(() => { resolve() }) })
    rmSync(localHome, { recursive: true, force: true })
  }
} finally {
  rmSync(tlsHome, { recursive: true, force: true })
}

// apply() serves HTTPS next to HTTP and trusts the HTTPS port in plugin fences.
// A self-signed certificate is announced as a labelled fallback: it never gets
// the `open:` label that tells the operator to click it.
fenceCalls.length = 0
const secureContext = fakeContext(['100.64.0.9'], { bound: [{ address: '100.64.0.9', port: 3080 }] })
plugin.internals.startTlsServers = async () => ({ bound: [{ address: '100.64.0.9', port: 8443 }], failures: [], close() {} })
const realFqdn = plugin.internals.tailscaleFqdn
plugin.internals.tailscaleFqdn = () => 'virt.tail316328.ts.net'
const secureLogs = captureLogs(4)
try {
  plugin.apply(secureContext.ctx as never)
  await deadline(secureLogs.done, 'the mixed HTTP/HTTPS announcement')
} finally {
  secureLogs.restore()
  plugin.internals.tailscaleFqdn = realFqdn
}
assert.deepStrictEqual(fenceCalls.map((call) => call.port), [3080, 8443], 'both served ports are trusted in plugin fences')
assert.deepStrictEqual(secureLogs.lines, [
  'dsh-tailnet: open: http://100.64.0.9:3080/?token=t',
  'dsh-tailnet: also: http://virt.tail316328.ts.net:3080/?token=t',
  "dsh-tailnet: self-signed: https://100.64.0.9:8443/?token=t (the browser will warn; run 'sudo tailscale set --operator=$USER' for a trusted certificate)",
  "dsh-tailnet: self-signed: https://virt.tail316328.ts.net:8443 (the browser will warn; run 'sudo tailscale set --operator=$USER' for a trusted certificate)",
], 'the trusted plain URL opens; the self-signed HTTPS pair is labelled, never offered as the URL to open')

// The incident this announcement exists for: `tailscale serve` already owns the
// tailnet port, so the plain forwarder loses the bind and the URL it would have
// printed is dead. The live HTTPS URL the incumbent fronts is announced, and
// nothing else.
const served = fakeContext(['100.64.0.11'])
plugin.internals.startForwarders = async () => ({
  bound: [],
  failures: [{ address: '100.64.0.11', error: Object.assign(new Error('listen EADDRINUSE: address already in use 100.64.0.11:3080'), { code: 'EADDRINUSE' }) }],
  close() {},
})
plugin.internals.tailscaleFqdn = () => 'virt.tail316328.ts.net'
plugin.internals.probeUrl = async (candidate) => candidate.url === 'https://virt.tail316328.ts.net:3080'
// A front door that already answers over HTTPS needs no second one: opening
// our own HTTPS port next to it would publish the same GUI twice, and once
// behind a certificate the browser complains about.
let secondTlsAsked = false
let secondCertificateAsked = false
plugin.internals.startTlsServers = async () => {
  secondTlsAsked = true
  return { bound: [], failures: [], close() {} }
}
plugin.internals.ensureCertificate = () => {
  secondCertificateAsked = true
  return { cert: 'CERT', key: 'KEY', source: 'self-signed', certFile: '/tmp/c.pem', keyFile: '/tmp/k.pem' }
}
const servedLogs = captureLogs(2)
try {
  plugin.apply(served.ctx as never)
  await deadline(servedLogs.done, 'the incumbent-HTTPS announcement')
} finally {
  servedLogs.restore()
}
assert.deepStrictEqual(servedLogs.lines, [
  'dsh-tailnet: 3080 is already served over HTTPS by another process; not opening a second HTTPS port',
  'dsh-tailnet: open: https://virt.tail316328.ts.net:3080',
], 'a port lost to another process yields the live HTTPS URL and one port, never the dead plain one or a second listener')
assert.strictEqual(secondTlsAsked, false, 'a port already served over HTTPS opens no second HTTPS listener')
assert.strictEqual(secondCertificateAsked, false, 'and does no certificate work for one')

// DSH_REMOTE_TLS=off leaves the deployment exactly as it was before this
// feature: one plain listener, no certificate work at all.
const plainOnly = fakeContext(['100.64.0.10'])
let certificateAsked = false
plugin.internals.ensureCertificate = () => {
  certificateAsked = true
  return { cert: 'CERT', key: 'KEY', source: 'self-signed', certFile: '/tmp/c.pem', keyFile: '/tmp/k.pem' }
}
const savedTlsMode = process.env.DSH_REMOTE_TLS
process.env.DSH_REMOTE_TLS = 'off'
try {
  plugin.apply(plainOnly.ctx as never)
} finally {
  if (savedTlsMode === undefined) delete process.env.DSH_REMOTE_TLS
  else process.env.DSH_REMOTE_TLS = savedTlsMode
}
assert.strictEqual(certificateAsked, false, 'a disabled HTTPS listener never touches certificates')

// `8443` closed is the normal end state once `tailscale serve` fronts the tailnet
// port: the front door is still HTTPS, and the journal line `systemctl status`
// shows must be that URL. The plain twin answers the proxy's 400, so announcing
// it sends the operator to a dead origin that cannot reconnect.
const fronted = fakeContext(['100.64.0.12'])
plugin.internals.tailscaleFqdn = () => 'virt.tail316328.ts.net'
plugin.internals.startForwarders = async () => ({
  bound: [],
  failures: [{ address: '100.64.0.12', error: Object.assign(new Error('listen EADDRINUSE: address already in use 100.64.0.12:3080'), { code: 'EADDRINUSE' }) }],
  close() {},
})
plugin.internals.probeUrl = async (candidate) => candidate.url === 'https://virt.tail316328.ts.net:3080'
let tlsAskedWithSecondPortOff = false
plugin.internals.startTlsServers = async () => {
  tlsAskedWithSecondPortOff = true
  return { bound: [], failures: [], close() {} }
}
const frontedFenceCalls = fenceCalls.length
const frontedErrors: string[] = []
const frontedLogs = captureLogs(1)
const savedFrontedError = console.error
process.env.DSH_REMOTE_TLS = 'off'
try {
  console.error = (line: string) => { frontedErrors.push(line) }
  plugin.apply(fronted.ctx as never)
  await deadline(frontedLogs.done, 'the fronted-HTTPS announcement')
} finally {
  frontedLogs.restore()
  console.error = savedFrontedError
  if (savedTlsMode === undefined) delete process.env.DSH_REMOTE_TLS
  else process.env.DSH_REMOTE_TLS = savedTlsMode
}
assert.deepStrictEqual(frontedLogs.lines, ['dsh-tailnet: open: https://virt.tail316328.ts.net:3080'], 'a tailnet port fronted over HTTPS is announced as HTTPS even with the second listener off')
assert.deepStrictEqual(frontedErrors, ['dsh-tailnet: cannot listen on 100.64.0.12:3080 (listen EADDRINUSE: address already in use 100.64.0.12:3080)'], 'the lost bind is still explained, so the dead plain URL is not a mystery')
assert.strictEqual(tlsAskedWithSecondPortOff, false, 'a disabled HTTPS listener starts no listener')
assert.deepStrictEqual(fenceCalls.slice(frontedFenceCalls).map((call) => call.port), [3080], 'and trusts only the port it serves')

// --- Tokenless index rewrite (the `tailscale serve` front door) ---
// Serve terminates TLS itself and forwards plain HTTP to the loopback
// listener, so no dsh-remote listener ever sees that traffic. DSH 0.3.0
// publishes signed entry URLs through `webserver/entry-url` and runs
// `webserver/request` middleware before route matching; dsh-remote prepends a
// rewrite that attaches the launch token to a tokenless ts.net HTTPS root
// load, so the host authentication plugin mints the session cookie. Every
// other load is untouched, and a cookie-valid load is not re-tokenized.
{
  // Reading `connection.authentication` off the Connection proxy throws unless
  // the plugin declared that nested service in its inject list; the registry
  // itself is reachable through `ctx.get('connection.authentication')`.
  const authentication = {
    authenticate(request: { headers: Record<string, string | string[] | undefined> }) {
      return request.headers.cookie === 'session=ok' ? { peer: { id: 'browser' } } : { rejection: 401 }
    },
  }
  const sessionConnection = {
    get authentication(): never {
      throw new Error('connection.authentication requires an inject declaration')
    },
  }
  const sessionServices = { connection: sessionConnection, authentication }
  const savedFqdn = plugin.internals.tailscaleFqdn
  const routed = fakeContext(['100.64.0.13'], {}, sessionServices)
  plugin.internals.tailscaleFqdn = () => 'virt.tail316328.ts.net'
  try {
    plugin.apply(routed.ctx as never)
  } finally {
    plugin.internals.tailscaleFqdn = savedFqdn
  }
  assert.deepStrictEqual(routed.routes, [], 'the plugin no longer claims the exact index route')
  assert.strictEqual(routed.requestListeners.length, 1, 'a ts.net node installs one tokenless rewrite')
  assert.strictEqual(routed.requestListeners[0]?.options?.prepend, true, 'the rewrite runs before the host authentication middleware')
  const rewrite = routed.requestListeners[0]?.run
  assert(typeof rewrite === 'function')
  if (typeof rewrite !== 'function') throw new Error('the tokenless rewrite is missing')

  const host = 'virt.tail316328.ts.net:3080'
  const request = (headers: Record<string, string | string[] | undefined>, overrides: Partial<RequestFacts> = {}): RequestFacts => ({
    method: 'GET',
    url: '/',
    ...overrides,
    headers,
  })
  const run = async (req: RequestFacts) => {
    let nextUrl: string | undefined
    await rewrite(req, undefined, async () => { nextUrl = req.url })
    return nextUrl
  }

  const beforeToken = routed.entryUrlCalls
  assert.strictEqual(
    await run(request({ host, 'x-forwarded-proto': 'https' })),
    '/?token=t',
    'a tokenless ts.net HTTPS root load gains the launch token and continues to the token exchange',
  )
  assert.strictEqual(routed.entryUrlCalls, beforeToken + 1, 'the launch token comes from the entry URL contributor')
  const afterToken = routed.entryUrlCalls

  assert.strictEqual(
    await run(request({ host, 'x-forwarded-proto': 'https', cookie: 'session=ok' })),
    '/',
    'a valid browser session is not re-tokenized',
  )
  assert.strictEqual(routed.entryUrlCalls, afterToken, 'a live session needs no launch token')

  // DSH 0.3.0's source policy rejects a cross-site navigation; the rewrite
  // still must not re-tokenize it, or redirecting back to `/` would loop.
  assert.strictEqual(
    await run(request(
      { host, 'x-forwarded-proto': 'https', cookie: 'session=ok', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' },
    )),
    '/',
    'a cross-site navigation with a valid session is not re-tokenized',
  )

  assert.strictEqual(
    await run(request({ host, 'x-forwarded-proto': 'http' })),
    '/',
    'a plain-HTTP ts.net load still needs the token',
  )
  assert.strictEqual(
    await run(request({ host: '100.64.0.13:3080', 'x-forwarded-proto': 'https' })),
    '/',
    'an IP authority over HTTPS still needs the token',
  )
  assert.strictEqual(
    await run(request({ host, 'x-forwarded-proto': 'https' }, { url: '/?token=wrong' })),
    '/?token=wrong',
    'an explicit token is not quietly replaced',
  )
  assert.strictEqual(
    await run(request({ host, 'x-forwarded-proto': 'https' }, { url: '/api' })),
    '/api',
    'only the root index load is rewritten',
  )
  assert.strictEqual(
    await run(request({ host, 'x-forwarded-proto': 'https' }, { method: 'POST' })),
    '/',
    'only a GET exchange is rewritten',
  )
  assert.strictEqual(
    await run(request({ host })),
    '/',
    'a missing forwarded proto proves nothing',
  )
  assert.strictEqual(routed.entryUrlCalls, afterToken, 'non-qualifying loads never resolve a token')

  const savedTokenless = process.env.DSH_REMOTE_TOKENLESS_TSNET
  process.env.DSH_REMOTE_TOKENLESS_TSNET = 'off'
  const optedOut = fakeContext(['100.64.0.13'], {}, sessionServices)
  plugin.internals.tailscaleFqdn = () => 'virt.tail316328.ts.net'
  try {
    plugin.apply(optedOut.ctx as never)
  } finally {
    plugin.internals.tailscaleFqdn = savedFqdn
    if (savedTokenless === undefined) delete process.env.DSH_REMOTE_TOKENLESS_TSNET
    else process.env.DSH_REMOTE_TOKENLESS_TSNET = savedTokenless
  }
  assert.deepStrictEqual(optedOut.routes, [], 'the opt-out claims no index route')
  assert.deepStrictEqual(optedOut.requestListeners, [], 'the opt-out installs no tokenless rewrite')

  const nonTs = fakeContext(['100.64.0.13'], {}, sessionServices)
  plugin.internals.tailscaleFqdn = () => 'virt.example.com'
  try {
    plugin.apply(nonTs.ctx as never)
  } finally {
    plugin.internals.tailscaleFqdn = savedFqdn
  }
  assert.deepStrictEqual(nonTs.requestListeners, [], 'only a *.ts.net node installs the rewrite')

  // The legacy Connection seam is still read when a host has not moved to the
  // entry-url/webServer middleware shape yet.
  const legacy = {
    authenticatedUrl: (base: string) => `${base}?token=sekret`,
    authorizeIndex: (req: { headers: Record<string, string | string[] | undefined> }) => req.headers.cookie === 'session=ok',
  }
  const legacyReq = { method: 'GET', url: '/', headers: { host: 'virt.tail.ts.net:8443' } }
  assert.strictEqual(
    plugin.tokenlessIndexRewrite(undefined, legacy, legacyReq, 'https'),
    '/?token=sekret',
    'the legacy authenticatedUrl seam still supplies the token',
  )
  assert.strictEqual(
    plugin.tokenlessIndexRewrite(undefined, legacy, { ...legacyReq, headers: { ...legacyReq.headers, cookie: 'session=ok' } }, 'https'),
    undefined,
    'the legacy authorizeIndex probe still skips a live session',
  )
}

// --- Tokenless rewrite at the HTTPS listener ---
// The HTTPS listener rewrites before the loopback webserver sees the request,
// so it needs the same authenticated-load check as the loopback middleware.
// Rewriting a cookie-bearing load there would keep handing the token provider a
// token, and its 303 `./` would send the browser back through an endless
// redirect chain.
{
  const savedInternals = {
    startForwarders: plugin.internals.startForwarders,
    incumbentServesHttps: plugin.internals.incumbentServesHttps,
    ensureCertificate: plugin.internals.ensureCertificate,
    startTlsServers: plugin.internals.startTlsServers,
    probeUrl: plugin.internals.probeUrl,
  }
  let started: (() => void) | undefined
  const startedPromise = new Promise<void>((resolve) => { started = resolve })
  let nonTsStarted: (() => void) | undefined
  const nonTsStartedPromise = new Promise<void>((resolve) => { nonTsStarted = resolve })
  // Pending fire-and-forget listeners from the apply cases above finish on the
  // same event loop. Give these direct listeners their own ports so their calls
  // cannot be mistaken for them as they unwind.
  const listenerSecurePort = 9443
  const nonTsSecurePort = 9444
  const tlsOptions: TlsOptions[] = []
  const nonTsTlsOptions: TlsOptions[] = []
  plugin.internals.startForwarders = async () => ({ bound: [], failures: [], close() {} })
  plugin.internals.incumbentServesHttps = async () => false
  plugin.internals.ensureCertificate = () => ({ cert: 'CERT', key: 'KEY', source: 'self-signed', certFile: '/tmp/c.pem', keyFile: '/tmp/k.pem' })
  plugin.internals.startTlsServers = async (options) => {
    if (options.port === listenerSecurePort) {
      tlsOptions.push(options)
      started?.()
    }
    if (options.port === nonTsSecurePort) {
      nonTsTlsOptions.push(options)
      nonTsStarted?.()
    }
    return { bound: [], failures: [], close() {} }
  }
  plugin.internals.probeUrl = async () => true
  const authentication = {
    authenticate(req: { headers: Record<string, string | string[] | undefined> }) {
      return req.headers.cookie === 'session=ok' ? { peer: { id: 'browser' } } : { rejection: 401 }
    },
  }
  const connection = {
    get authentication(): never {
      throw new Error('connection.authentication requires an inject declaration')
    },
  }
  const listenerCtx = {
    webServer: {},
    get(service: string) {
      if (service === 'connection') return connection
      if (service === 'connection.authentication') return authentication
      return undefined
    },
    emit(_thisArg: unknown, event: string, ...args: unknown[]) {
      if (event !== 'webserver/entry-url') throw new Error(`unexpected event ${event}`)
      const url = new URL(args[0] as string)
      url.searchParams.set('token', 'sekret')
      ;(args[1] as { label?: string, url: string, open?: boolean }[]).push({ label: 'dsh web', url: url.href, open: true })
    },
  }
  const listener = plugin.serveTailnet(listenerCtx, { addresses: ['127.0.0.1'], fqdn: 'virt.tail316328.ts.net', port: 3080, securePort: listenerSecurePort })
  await startedPromise
  const rewrite = tlsOptions[0]?.rewriteUrl
  assert(typeof rewrite === 'function', 'the ts.net HTTPS listener installs the tokenless rewrite')
  if (typeof rewrite === 'function') {
    assert.strictEqual(
      rewrite({ method: 'GET', url: '/', headers: { host: 'virt.tail316328.ts.net:8443', cookie: 'session=ok', 'x-forwarded-proto': 'https' } }),
      undefined,
      'the HTTPS listener leaves an authenticated tokenless load unrewritten',
    )
    assert.strictEqual(
      rewrite({ method: 'GET', url: '/', headers: { host: 'virt.tail316328.ts.net:8443', 'x-forwarded-proto': 'https' } }),
      '/?token=sekret',
      'the HTTPS listener still gives an unauthenticated tokenless load the internal token',
    )
    assert.strictEqual(
      rewrite({
        method: 'GET',
        url: '/',
        headers: {
          host: 'virt.tail316328.ts.net:8443',
          cookie: 'session=ok',
          'x-forwarded-proto': 'https',
          'sec-fetch-site': 'cross-site',
        },
      }),
      undefined,
      'the HTTPS listener leaves a cross-site navigation with a valid session unrewritten',
    )
  }
  listener()

  // The direct listener applies the same ts.net scope as the loopback
  // middleware: a non-ts.net fqdn gets no tokenless rewrite.
  const nonTsListener = plugin.serveTailnet(listenerCtx, {
    addresses: ['127.0.0.1'],
    fqdn: 'virt.example.com',
    port: 3080,
    securePort: nonTsSecurePort,
  })
  await nonTsStartedPromise
  assert.strictEqual(nonTsTlsOptions[0]?.rewriteUrl, undefined, 'a non-ts.net HTTPS listener installs no tokenless rewrite')
  nonTsListener()
  Object.assign(plugin.internals, savedInternals)
}
