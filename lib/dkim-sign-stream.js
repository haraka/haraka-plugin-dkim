import crypto from 'node:crypto'
import { Writable } from 'node:stream'

import * as utils from '@haraka/utils'

import DKIMObject from './dkim-object.js'

/**
 * @typedef {object} SignProperties
 * @property {string} selector
 * @property {string} domain
 * @property {crypto.KeyLike} private_key
 * @property {string[]} headers names of the headers to sign
 * @property {'simple' | 'relaxed'} [body_canon] default simple
 *
 * @typedef {object} SignableHeader
 * @property {(name: string) => string[]} get_all every instance of a header, top to bottom
 */

export default class DKIMSignStream extends Writable {
  /** @type {(dkim_header: string) => void} */
  #resolve = () => {}
  /** @type {(err: Error) => void} */
  #reject = () => {}

  /**
   * @param {SignProperties} props
   * @param {SignableHeader} header the message's parsed header
   */
  constructor(props, header) {
    super()
    /**
     * Resolves to the DKIM-Signature header value once the stream ends.
     * Rejects when signing fails or the stream is destroyed first.
     * @type {Promise<string>}
     */
    this.done = new Promise((resolve, reject) => {
      this.#resolve = resolve
      this.#reject = reject
    })
    // a caller that never awaits done must not crash the process
    this.done.catch(() => {})
    // done carries every error, so an 'error' event without a listener
    // must not crash the process either
    this.on('error', () => {})

    this.selector = props.selector

    // fix issue #2668 renaming reserved kw/property of 'domain' to 'domain_name'
    this.domain_name = props.domain
    this.private_key = props.private_key
    this.headers_to_sign = props.headers
    this.header = header
    this.found_eoh = false
    /** @type {{ ar: Buffer[], len: number }} */
    this.buffer = { ar: [], len: 0 }
    this.hash = crypto.createHash('SHA256')
    /** @type {{ ar: Buffer[], len: number }} */
    this.line_buffer = { ar: [], len: 0 }
    this.signer = crypto.createSign('RSA-SHA256')
    this.body_found = false
    this.body_canon = props.body_canon || 'simple'
  }

  /**
   * @param {Buffer} chunk
   * @param {BufferEncoding} _encoding
   * @param {(error?: Error | null) => void} callback
   */
  _write(chunk, _encoding, callback) {
    this.#processChunk(chunk)
    callback()
  }

  /** @param {Buffer} buf */
  #processChunk(buf) {
    if (this.buffer.ar.length) {
      this.buffer.ar.push(buf)
      this.buffer.len += buf.length
      const nb = Buffer.concat(this.buffer.ar, this.buffer.len)
      buf = nb
      this.buffer = { ar: [], len: 0 }
    }
    let offset
    while ((offset = utils.indexOfLF(buf)) !== -1) {
      let line = buf.subarray(0, offset + 1)
      if (buf.length > offset) {
        buf = buf.subarray(offset + 1)
      }

      if (this.body_canon === 'relaxed') {
        line = DKIMObject.canonicalize(line)
      }

      if (line.length === 2 && line[0] === 0x0d && line[1] === 0x0a) {
        if (!this.found_eoh) {
          this.found_eoh = true
        } else {
          // Store any empty lines so that we can discard
          // any trailing CRLFs at the end of the message
          this.line_buffer.ar.push(line)
          this.line_buffer.len += line.length
        }
      } else {
        if (!this.found_eoh) continue
        this.#hashBodyLine(line)
      }
    }
    if (buf.length) {
      this.buffer.ar.push(buf)
      this.buffer.len += buf.length
    }
  }

  /** @param {Buffer} line */
  #hashBodyLine(line) {
    if (this.line_buffer.ar.length) {
      const lb = Buffer.concat(this.line_buffer.ar, this.line_buffer.len)
      this.line_buffer = { ar: [], len: 0 }
      this.hash.update(lb)
    }
    this.hash.update(line)
    this.body_found = true
  }

  #finalizeBodyHash() {
    if (this.buffer.ar.length) this.#processChunk(Buffer.from('\r\n'))

    // RFC 6376 §3.4.3: a simple empty body is one CRLF; relaxed (§3.4.4) stays empty
    if (!this.body_found && this.body_canon === 'simple') {
      this.hash.update(Buffer.from('\r\n'))
    }

    return this.hash.digest('base64')
  }

  // Feed the relaxed-canonicalized signed headers into the signer and
  // return the list of header names that were present, with one entry per
  // signed instance.
  //
  // RFC 6376 §5.4.2: when a header name occurs more than once, the signer
  // MUST sign instances bottom-to-top and list the name once per instance
  // in h=. `get_all()` returns instances in insertion (top-to-bottom)
  // order, so we iterate in reverse.
  #signHeaders() {
    const headers = []
    for (const element of this.headers_to_sign) {
      const instances = this.header.get_all(element)
      for (let i = instances.length - 1; i >= 0; i--) {
        let head = instances[i]
        if (!head) continue
        head = head.replace(/\r?\n/gm, '')
        head = head.replace(/\s+/gm, ' ')
        head = head.replace(/\s+$/gm, '')
        this.signer.update(`${element.toLowerCase()}:${head}\r\n`)
        headers.push(element)
      }
    }
    return headers
  }

  /**
   * @param {string} bodyhash
   * @param {string[]} headers
   */
  #assembleHeader(bodyhash, headers) {
    let dkim_header = `v=1; a=rsa-sha256; c=relaxed/${this.body_canon}; d=${this.domain_name}; s=${this.selector}; h=${headers.join(':')}; bh=${bodyhash}; b=`
    this.signer.update(`dkim-signature:${dkim_header}`)
    const signature = this.signer.sign(this.private_key, 'base64')
    dkim_header = `v=1; a=rsa-sha256; c=relaxed/${this.body_canon};\r\n\td=${this.domain_name}; s=${this.selector};\r\n\th=${headers.join(':')};\r\n\tbh=${bodyhash};\r\n\tb=`
    dkim_header += signature.slice(0, 74)
    for (let i = 74; i < signature.length; i += 76) {
      dkim_header += `\r\n\t${signature.slice(i, i + 76)}`
    }
    return dkim_header
  }

  /** @param {(error?: Error | null) => void} callback */
  _final(callback) {
    try {
      const bodyhash = this.#finalizeBodyHash()
      const headers = this.#signHeaders()
      this.#resolve(this.#assembleHeader(bodyhash, headers))
    } catch (err) {
      this.#reject(/** @type {Error} */ (err))
    }
    callback()
  }

  /**
   * @param {Error | null} err
   * @param {(error?: Error | null) => void} callback
   */
  _destroy(err, callback) {
    this.#reject(err ?? new Error('Stream destroyed'))
    callback(err)
  }
}
