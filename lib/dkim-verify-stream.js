import { Writable } from 'node:stream'

import * as utils from '@haraka/utils'

import DKIMObject from './dkim-object.js'

/**
 * @typedef {import('./dkim-object.js').DKIMResult} DKIMResult
 * @typedef {import('./dkim-object.js').DKIMVerifyOptions} DKIMVerifyOptions
 *
 * @typedef {DKIMResult & { emit_log_level?: string }} SignatureResult
 *
 * @typedef {object} VerifyOutcome
 * @property {'pass' | 'tempfail' | 'fail' | 'invalid' | 'none'} result the most favorable result across all signatures
 * @property {SignatureResult[]} results one entry per DKIM-Signature
 */

// RFC 6376 §6.1: take the most favorable result across all signatures.
const RESULT_PRIORITY = ['pass', 'tempfail', 'fail', 'invalid', 'none']

class Buf {
  constructor() {
    /** @type {Buffer[]} */
    this.bar = []
    this.blen = 0
  }

  /** @param {Buffer} [buf] */
  pop(buf = Buffer.from('')) {
    if (!this.bar.length) return buf
    if (buf.length) {
      this.bar.push(buf)
      this.blen += buf.length
    }
    const nb = Buffer.concat(this.bar, this.blen)
    this.bar = []
    this.blen = 0
    return nb
  }

  /** @param {Buffer} buf */
  push(buf) {
    if (buf.length) {
      this.bar.push(buf)
      this.blen += buf.length
    }
  }
}

export default class DKIMVerifyStream extends Writable {
  /** @type {(outcome: VerifyOutcome) => void} */
  #resolve = () => {}
  /** @type {(err: Error) => void} */
  #reject = () => {}
  #stopped = false

  /** @param {DKIMVerifyOptions} [opts] */
  constructor(opts = {}) {
    super()
    /**
     * Resolves once every signature has a verdict, or as soon as the
     * headers end without a DKIM-Signature. Rejects when the headers are
     * too large or the stream is destroyed first.
     * @type {Promise<VerifyOutcome>}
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
    this._in_body = false
    this.buffer = new Buf()
    /** @type {string[]} */
    this.headers = []
    /** @type {Record<string, string[]>} */
    this.header_idx = {}
    /** @type {DKIMObject[]} */
    this.dkim_objects = []
    this.opts = opts
    this.header_size = 0
    this.max_header_size = Number(process.env.MAX_HEADER_SIZE) || 1024 * 1024
  }

  /** @param {string} str */
  debug(str) {
    console.debug(str)
  }

  /**
   * @param {DKIMResult[]} verdicts
   * @returns {VerifyOutcome}
   */
  #aggregate(verdicts) {
    /** @type {VerifyOutcome['result']} */
    let result = 'none'
    /** @type {SignatureResult[]} */
    const results = []
    for (const verdict of verdicts) {
      this.debug(JSON.stringify(verdict))
      /** @type {SignatureResult} */
      const res = { ...verdict }
      if (res.error && this.opts.sigerror_log_level) {
        res.emit_log_level = this.opts.sigerror_log_level
      }
      results.push(res)
      if (
        RESULT_PRIORITY.indexOf(verdict.result) <
        RESULT_PRIORITY.indexOf(result)
      ) {
        result = verdict.result
      }
    }
    return { result, results }
  }

  #indexHeaders() {
    for (const header of this.headers) {
      const match = /^([^: ]+):\s*((:?.|[\r\n])*)/.exec(header)
      if (!match) continue
      const header_name = match[1]
      if (!header_name) continue
      const hn = header_name.toLowerCase()
      if (!this.header_idx[hn]) this.header_idx[hn] = []
      this.header_idx[hn].push(header)
    }
  }

  #createDkimObjects() {
    const dkim_headers = this.header_idx['dkim-signature']
    this.debug(`Found ${dkim_headers.length} DKIM signatures`)
    for (const dkimHeader of dkim_headers) {
      this.dkim_objects.push(
        new DKIMObject(dkimHeader, this.header_idx, this.opts),
      )
    }
  }

  /** @param {Buffer} line */
  #accumulateHeaderLine(line) {
    if (line[0] === 0x20 || line[0] === 0x09) {
      // Header continuation
      this.headers[this.headers.length - 1] += line.toString('utf-8')
    } else {
      this.headers.push(line.toString('utf-8'))
    }
  }

  /**
   * @param {Buffer | null} buf null flushes the partial last line and ends
   *   the headers, if they haven't ended; the extra blank body line is
   *   trailing, which both body canonicalizations ignore
   */
  #handleBuf(buf) {
    if (this.#stopped) return
    buf =
      buf === null
        ? Buffer.concat([this.buffer.pop(), Buffer.from('\r\n\r\n')])
        : this.buffer.pop(buf)

    let offset
    while ((offset = utils.indexOfLF(buf)) !== -1) {
      let line = buf.subarray(0, offset + 1)
      if (buf.length > offset) {
        buf = buf.subarray(offset + 1)
      }

      if (line[line.length - 2] !== 0x0d) {
        line = Buffer.concat(
          [line.subarray(0, line.length - 1), Buffer.from('\r\n')],
          line.length + 1,
        )
      }

      const isEndOfHeaders =
        line.length === 2 &&
        line[0] === 0x0d &&
        line[1] === 0x0a &&
        !this._in_body
      if (isEndOfHeaders) {
        this._in_body = true
        this.#indexHeaders()
        if (!this.header_idx['dkim-signature']) {
          this.#stopped = true
          this.#resolve({ result: 'none', results: [] })
          return
        }
        this.#createDkimObjects()
        continue
      }

      if (!this._in_body) {
        this.header_size += line.length
        if (this.header_size > this.max_header_size) {
          this.#stopped = true
          this.#reject(new Error('maximum header size exceeded'))
          return
        }
        this.#accumulateHeaderLine(line)
      } else {
        for (const dkimObject of this.dkim_objects) {
          dkimObject.add_body_line(line)
        }
      }
    }

    this.buffer.push(buf)
  }

  /**
   * @param {Buffer} chunk
   * @param {BufferEncoding} _encoding
   * @param {(error?: Error | null) => void} callback
   */
  _write(chunk, _encoding, callback) {
    try {
      this.#handleBuf(chunk)
    } catch (err) {
      this.#stopped = true
      this.#reject(/** @type {Error} */ (err))
    }
    callback()
  }

  /** @param {(error?: Error | null) => void} callback */
  _final(callback) {
    try {
      this.#handleBuf(null)
    } catch (err) {
      this.#stopped = true
      this.#reject(/** @type {Error} */ (err))
    }
    for (const dkimObject of this.dkim_objects) dkimObject.end()
    Promise.all(this.dkim_objects.map((o) => o.done)).then((verdicts) => {
      this.#resolve(this.#aggregate(verdicts))
      callback()
    })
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
