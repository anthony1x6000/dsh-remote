/**
 * Verified URL announcement.
 *
 * A tailnet deployment can front the GUI with several authorities, and the
 * operator must be able to copy one of them without checking anything. Two
 * ways to get that wrong are cheap to avoid:
 *
 *  - Announcing a listener that never bound. `EADDRINUSE` is a normal event
 *    (`tailscale serve` or an older `dsh` process may already own the port), but
 *    the URL it would have printed is dead on arrival.
 *  - Announcing a self-signed HTTPS URL next to a trusted one. The browser
 *    warns, the warning comes back after every reload, and the operator spends
 *    the afternoon re-trusting certificates instead of working.
 *
 * So every candidate is tested with a real request before it is printed: only a
 * URL that reaches DSH is announced, and trusted URLs are announced first with
 * the self-signed one kept apart and labelled.
 *
 * @module dsh-tailnet/announce
 */

import { request as httpsRequest } from 'node:https'
import { request as httpRequest } from 'node:http'

/**
 * Statuses DSH answers before authentication. Reaching any of them proves the
 * URL routes to the DSH listener; anything else (a proxy's 400, a TLS failure)
 * does not.
 */
export const ROUTED_STATUSES = new Set([200, 302, 303, 401])

/** How long one candidate gets before it counts as dead. */
export const PROBE_TIMEOUT_MS = 2500

/**
 * Announcement order: a trusted HTTPS URL first (secure context, no warning),
 * a trusted plain URL next, and a self-signed HTTPS URL last because the
 * browser warns about it.
 */
const RANK = { https: 0, http: 1, 'self-signed': 2 }

/**
 * The URLs worth testing, derived only from what actually bound.
 *
 * A plain forwarder that failed with `EADDRINUSE` means another program already
 * serves that port (a `tailscale serve` rule is the usual case), so both
 * schemes at that port are offered as candidates and the test picks the live
 * one. HTTPS at a taken port is checked against the system trust store, so a
 * certificate the browser would reject is never announced.
 * @param {object} options - deployment facts.
 * @param {string} [options.fqdn] MagicDNS name, when this machine has one.
 * @param {number} options.port - the DSH listener port.
 * @param {number | undefined} [options.securePort] HTTPS port, when enabled.
 * @param {{bound?: {address: string}[], failures?: {address: string, error: Error}[]}} [options.plain] - plain forwarder result.
 * @param {{bound?: {address: string}[], failures?: {address: string, error: Error}[], source?: string}} [options.tls] - HTTPS result, when it started.
 * @param {string} [options.cert] - the certificate our own HTTPS listener serves.
 * @returns {{url: string, kind: 'https' | 'http' | 'self-signed', ca?: string}[]}
 *   candidates in announcement order.
 */
export function candidateUrls({ fqdn = '', port, securePort, plain = {}, tls, cert = '' }) {
  const candidates = []
  const add = (url, kind, ca) => {
    if (candidates.some((candidate) => candidate.url === url)) return
    candidates.push(ca === undefined ? { url, kind } : { url, kind, ca })
  }
  const plainBound = plain.bound ?? []
  if (plainBound.length > 0) {
    for (const { address } of plainBound) add(`http://${address}:${port}`, 'http')
    if (fqdn) add(`http://${fqdn}:${port}`, 'http')
  }

  const secureBound = tls?.bound ?? []
  if (secureBound.length > 0 && securePort !== undefined) {
    const kind = tls.source === 'self-signed' ? 'self-signed' : 'https'
    const ca = kind === 'self-signed' ? cert : undefined
    for (const { address } of secureBound) add(`https://${address}:${securePort}`, kind, ca)
    if (fqdn) add(`https://${fqdn}:${securePort}`, kind, ca)
  }

  for (const failure of plain.failures ?? []) {
    if (failure.error?.code !== 'EADDRINUSE') continue
    for (const host of [failure.address, ...(fqdn ? [fqdn] : [])]) {
      add(`https://${host}:${port}`, 'https')
      add(`http://${host}:${port}`, 'http')
    }
  }

  return candidates.sort((left, right) => RANK[left.kind] - RANK[right.kind])
}

/**
 * One HTTP(S) GET against a candidate URL.
 * @param {string} url - absolute URL to fetch.
 * @param {object} [options] - request options.
 * @param {string} [options.ca] - PEM authority to trust (our own self-signed listener).
 * @param {number} [options.timeout] - deadline in milliseconds.
 * @returns {Promise<{status: number}>} the response status.
 */
export function defaultRequest(url, { ca, timeout = PROBE_TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(url)
    const secure = target.protocol === 'https:'
    const host = target.hostname.replace(/^\[/u, '').replace(/\]$/u, '')
    const options = {
      host,
      port: Number(target.port || (secure ? 443 : 80)),
      path: '/',
      method: 'GET',
      // A fresh connection per probe: a pooled socket would hide a dead listener.
      agent: false,
      ...(ca === undefined ? {} : { ca }),
      ...(secure && !isIpLiteral(host) ? { servername: host } : {}),
    }
    const request = (secure ? httpsRequest : httpRequest)(options, (response) => {
      response.resume()
      resolve({ status: response.statusCode ?? 0 })
    })
    request.setTimeout(timeout, () => {
      request.destroy(new Error(`probe timed out after ${timeout}ms`))
    })
    request.once('error', reject)
    request.end()
  })
}

/**
 * Whether a candidate URL actually reaches DSH.
 * @param {{url: string, ca?: string}} candidate - URL to test.
 * @param {object} [options] - test seams.
 * @param {(url: string, options: {ca?: string}) => Promise<{status: number}>} [options.request] - request implementation.
 * @returns {Promise<boolean>} true when DSH answered.
 */
export async function probeUrl(candidate, { request = defaultRequest } = {}) {
  try {
    const response = await request(candidate.url, candidate.ca === undefined ? {} : { ca: candidate.ca })
    return ROUTED_STATUSES.has(response.status)
  } catch {
    return false
  }
}

/**
 * Print the URLs that work, trusted ones first.
 *
 * A verified self-signed URL is never labelled as the URL to open: the operator
 * gets it with the browser-warning caveat and the one command that fixes it.
 * It is left out entirely once a trusted HTTPS URL answers. When nothing
 * answers, nothing that looks like an invitation is printed.
 * @param {object} options - announcement.
 * @param {{url: string, kind: string, ca?: string}[]} options.candidates - candidates in preference order.
 * @param {(candidate: object) => Promise<boolean>} [options.probe] - reachability test.
 * @param {(url: string) => string} [options.buildUrl] - tokenizes a base URL.
 * @param {(line: string) => void} [options.log] - announcement sink.
 * @returns {Promise<{verified: {url: string, kind: string}[]}>} what was verified.
 */
export async function announceUrls({ candidates, probe = probeUrl, buildUrl = (url) => url, log = console.log }) {
  const verified = []
  for (const candidate of candidates) {
    if (await probe(candidate)) verified.push(candidate)
  }
  if (verified.length === 0) {
    if (candidates.length > 0) {
      log(`dsh-tailnet: none of ${candidates.length} candidate URL(s) answered; see the listener errors above`)
    }
    return { verified }
  }
  const trusted = verified.filter((candidate) => candidate.kind !== 'self-signed')
  const selfSigned = verified.filter((candidate) => candidate.kind === 'self-signed')
  const [first, ...rest] = trusted
  if (first !== undefined) log(`dsh-tailnet: open: ${buildUrl(first.url)}`)
  for (const candidate of rest) log(`dsh-tailnet: also: ${buildUrl(candidate.url)}`)
  // A trusted HTTPS URL is a complete answer: the certificate-warning fallback
  // would only invite the click that produces the warning. It stays listed when
  // the best trusted URL is plain HTTP, because that page is an insecure
  // context and the HTTPS fallback restores the features that need one.
  const trustedHttps = trusted.some((candidate) => candidate.kind === 'https')
  for (const candidate of trustedHttps ? [] : selfSigned) {
    log(`dsh-tailnet: self-signed: ${buildUrl(candidate.url)} (the browser will warn; run 'sudo tailscale set --operator=$USER' for a trusted certificate)`)
  }
  return { verified }
}

/**
 * Whether another process already serves the tailnet port over HTTPS.
 *
 * `EADDRINUSE` alone proves only that something owns the port; `tailscale
 * serve` is the usual owner, but so could be an unrelated daemon. A trusted
 * `https://` answer proves the front door leads to DSH, so opening our own
 * HTTPS port beside it would expose the same GUI a second time — once behind a
 * certificate warning the browser makes the operator click through.
 * @param {object} options - deployment facts.
 * @param {string} [options.fqdn] - MagicDNS name, when this machine has one.
 * @param {string[]} [options.addresses] - tailnet addresses.
 * @param {number} options.port - the port under test.
 * @param {{address: string, error: Error}[]} [options.failures] - plain forwarder failures.
 * @param {(candidate: object) => Promise<boolean>} [options.probe] - reachability test.
 * @returns {Promise<boolean>} true when a trusted HTTPS front door answered.
 */
export async function incumbentServesHttps({ fqdn = '', addresses = [], port, failures = [], probe = probeUrl }) {
  const taken = failures.some((failure) => failure.error?.code === 'EADDRINUSE')
  if (!taken) return false
  const hosts = [...addresses, ...(fqdn ? [fqdn] : [])]
  // Parallel: one unroutable address must not delay the name that answers.
  const answers = await Promise.all(hosts.map((host) => probe({ url: `https://${host}:${port}`, kind: 'https' })))
  return answers.some(Boolean)
}

/** @param {string} host @returns {boolean} whether the host is an IP literal (no SNI allowed). */
function isIpLiteral(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/u.test(host) || host.includes(':')
}
