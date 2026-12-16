/**
 * The byte relay both tailnet listeners share.
 *
 * Piping in both directions keeps the protocol out of the picture: HTTP,
 * WebSocket upgrades, and the TLS handshake of the plain listener all pass
 * through untouched. The HTTPS listener terminates TLS first and then hands the
 * decrypted stream to this same relay.
 *
 * @module dsh-tailnet/relay
 */

import { connect } from 'node:net'

/**
 * Relay one accepted socket to the DSH listener in both directions.
 * @param {import('node:net').Socket} socket accepted peer socket.
 * @param {object} target - where the bytes go.
 * @param {string} target.host listener host (DSH's loopback address).
 * @param {number} target.port listener port.
 * @param {Set<import('node:net').Socket>} [target.sockets] live sockets to
 *   track for shutdown; a fresh set is used when omitted.
 * @returns {import('node:net').Socket} the upstream socket.
 */
export function relay(socket, { host, port, sockets = new Set() }) {
  sockets.add(socket)
  socket.once('close', () => { sockets.delete(socket) })
  const upstream = connect({ host, port })
  sockets.add(upstream)
  upstream.once('close', () => { sockets.delete(upstream) })
  // A half-open failure must tear down its peer: raw relays otherwise leak
  // sockets until the process exits.
  socket.on('error', () => { upstream.destroy() })
  upstream.on('error', () => { socket.destroy() })
  socket.pipe(upstream)
  upstream.pipe(socket)
  return upstream
}
