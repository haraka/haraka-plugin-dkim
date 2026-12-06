import fs from 'node:fs/promises'
import path from 'node:path'

import { parseHeader } from '@haraka/email-address'
import * as utils from '@haraka/utils'

import { DKIMObject, DKIMSignStream, DKIMVerifyStream } from './lib/dkim.js'

/**
 * @typedef {import('./lib/dkim.js').SignProperties} SignProperties
 * @typedef {import('./lib/dkim.js').SignatureResult} SignatureResult
 */

export function register() {
  const debug = (/** @type {string} */ str) => this.logdebug(str)
  DKIMObject.prototype.debug = debug
  DKIMVerifyStream.prototype.debug = debug

  this.load_dkim_ini()

  if (this.cfg.verify.enabled) {
    this.register_hook('data_post', 'dkim_verify')
  }

  // hook_pre_send_trans_email is always registered, and a config reload can
  // enable signing
  this.register_hook('data_post', 'note_relaying')

  if (this.cfg.sign.enabled) {
    this.register_hook('queue_outbound', 'hook_pre_send_trans_email')
  }
}

// outbound runs pre_send_trans_email with a connection that has no relaying
/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 */
export function note_relaying(next, connection) {
  const txn = connection?.transaction
  if (txn) txn.notes.dkim_relaying = connection.relaying
  next()
}

export function load_dkim_ini() {
  this.cfg = this.config.get(
    'dkim.ini',
    {
      booleans: ['-sign.enabled', '+verify.enabled'],
    },
    () => {
      this.load_dkim_ini()
    },
  )

  if (this.cfg.verify === undefined) this.cfg.verify = {}
  if (!this.cfg.verify.timeout) {
    this.cfg.verify.timeout = this.timeout ? this.timeout - 1 : 29
  }

  this.cfg.body_canon = this.get_body_canon()
  if (this.cfg.verify.sigerror_log_level !== undefined) {
    this.cfg.verify.sigerror_log_level = this.get_sigerror_log_level()
  }

  this.load_dkim_default_key()
  this.cfg.headers_to_sign = this.get_headers_to_sign()
}

/** @returns {'simple' | 'relaxed'} */
export function get_body_canon() {
  const body = this.cfg.canon?.body?.trim().toLowerCase()
  if (!body || body === 'simple') return 'simple'
  if (body === 'relaxed') return 'relaxed'
  this.logerror(`canon.body=${body} is not simple or relaxed, using simple`)
  return 'simple'
}

const LOG_LEVELS = [
  'data',
  'protocol',
  'debug',
  'info',
  'notice',
  'warn',
  'error',
  'crit',
  'alert',
  'emerg',
]

/** @returns {string | undefined} */
export function get_sigerror_log_level() {
  const level = this.cfg.verify.sigerror_log_level?.trim().toLowerCase()
  if (!level) return
  if (LOG_LEVELS.includes(level)) return level
  this.logerror(`verify.sigerror_log_level=${level} is not a log level`)
}

export function load_dkim_default_key() {
  this.private_key = this.config
    .get('dkim.private.key', 'data', () => {
      this.load_dkim_default_key()
    })
    .join('\n')
}

/**
 * @param {string} file path of a config file, relative to config/
 * @returns {string}
 */
export function load_key(file) {
  return this.config.get(file, 'data').join('\n')
}

/**
 * Signs outbound mail. Signing errors are recorded, and the message goes
 * out unsigned.
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 * @returns {Promise<void>}
 */
export async function hook_pre_send_trans_email(next, connection) {
  const txn = connection?.transaction
  if (!this.cfg.sign.enabled || !txn) return next()

  if (txn.notes?.dkim_signed) {
    connection.logdebug(this, 'already signed')
    return next()
  }

  // === false: mail a plugin creates has no SMTP session and no note
  if (txn.notes?.dkim_relaying === false) {
    connection.logdebug(this, 'not relaying, skip signing')
    return next()
  }

  try {
    await this.sign_message(connection)
  } catch (err) {
    // results logs it
    connection.transaction?.results.add(this, { err: err.message })
  }
  next()
}

/**
 * Sign the transaction's message and add its DKIM-Signature header. Skips
 * (resolves without signing) when no key is configured for the sender.
 * @param {any} connection
 * @returns {Promise<void>}
 */
export async function sign_message(connection) {
  const props = await this.get_sign_properties(connection)

  const txn = connection?.transaction
  if (!txn) return
  if (!props || !this.has_key_data(connection, props)) return

  connection.logdebug(this, `domain: ${props.domain}`)

  props.headers = this.cfg.headers_to_sign
  props.body_canon = this.cfg.body_canon

  try {
    const dkim_header = await this.run_sign_stream(txn, props)
    connection.loginfo(this, `signed for ${props.domain}`)
    txn.results.add(this, { pass: dkim_header })
    txn.add_header('DKIM-Signature', dkim_header)
    txn.notes.dkim_signed = true
  } finally {
    // Defensive unpipe — see haraka/message-stream#22.
    txn.message_stream.unpipe()
  }
}

/**
 * @param {any} txn
 * @param {SignProperties} props
 * @returns {Promise<string>} the DKIM-Signature header value
 */
export function run_sign_stream(txn, props) {
  return pipe_until_done(
    txn.message_stream,
    new DKIMSignStream(props, txn.header),
    {},
  )
}

/**
 * message-stream's pipe cleanup never ends a destination after a read
 * error, so pass the error on, or done never settles.
 * @template T
 * @param {any} message_stream
 * @param {import('node:stream').Writable & { done: Promise<T> }} dest
 * @param {object} opts
 * @returns {Promise<T>}
 */
function pipe_until_done(message_stream, dest, opts) {
  const onError = (/** @type {Error} */ err) => dest.destroy(err)
  message_stream.once('error', onError)
  message_stream.pipe(dest, opts)
  return dest.done.finally(() =>
    message_stream.removeListener('error', onError),
  )
}

/**
 * @param {any} connection
 * @returns {Promise<Partial<SignProperties> | undefined>}
 */
export async function get_sign_properties(connection) {
  if (!connection.transaction) return

  const domain = this.get_sender_domain(connection)

  if (!domain) {
    connection.transaction.results.add(this, {
      msg: 'sending domain not detected',
      emit: true,
    })
  }

  const props = { domain }

  let keydir
  try {
    keydir = await this.get_key_dir(connection, domain)
  } catch (err) {
    connection.logerror(
      this,
      `Error getting DKIM key_dir for ${domain}: ${err}`,
    )
    return props
  }

  if (!connection.transaction) return props

  if (keydir) {
    props.domain = path.basename(keydir) // keydir might be apex (vs sub)domain
    props.private_key = this.load_key(
      path.join('dkim', props.domain, 'private'),
    )
    props.selector = this.load_key(
      path.join('dkim', props.domain, 'selector'),
    ).trim()

    if (!props.selector) {
      connection.transaction.results.add(this, {
        err: `missing selector for domain ${domain}`,
      })
    }
    if (!props.private_key) {
      connection.transaction.results.add(this, {
        err: `missing dkim private_key for domain ${domain}`,
      })
    }

    if (props.selector && props.private_key) return props
  }

  // try [default / single domain] configuration
  if (this.cfg.sign.domain && this.cfg.sign.selector && this.private_key) {
    connection.transaction.results.add(this, {
      msg: 'using default key',
      emit: true,
    })

    props.domain = this.cfg.sign.domain
    props.private_key = this.private_key
    props.selector = this.cfg.sign.selector

    return props
  }

  connection.transaction?.results.add(this, {
    err: 'no valid DKIM properties found',
  })
  return props
}

/**
 * Resolve the most specific config/dkim/<domain> directory that exists,
 * walking from the full host up the label hierarchy (e.g. mail.example.com,
 * then example.com). The walk stops at two labels so we never match a
 * single-label TLD directory like config/dkim/com/. Admins who need
 * public-suffix-aware behavior (e.g. distinguishing example.co.uk from
 * co.uk) should configure explicit per-domain directories.
 * @param {any} connection
 * @param {string} [domain]
 * @returns {Promise<string | undefined>}
 */
export async function get_key_dir(connection, domain) {
  if (!domain) return

  const haraka_dir = process.env.HARAKA || ''
  const labels = domain.split('.')

  // i <= labels.length - 2 keeps at least 2 labels in the candidate.
  for (let i = 0; i <= labels.length - 2; i++) {
    const filePath = path.resolve(
      haraka_dir,
      'config',
      'dkim',
      labels.slice(i).join('.'),
    )
    try {
      const stats = await fs.stat(filePath)
      if (stats.isDirectory()) {
        connection.logdebug(this, filePath)
        return filePath
      }
    } catch {
      // not found / not accessible — try the next, less specific label
    }
  }

  connection.logdebug(this, `no key dir for ${domain}`)
}

/**
 * @param {any} conn
 * @param {Partial<SignProperties>} props
 * @returns {props is SignProperties}
 */
export function has_key_data(conn, props) {
  let missing
  if (!props.private_key) {
    missing = 'private key'
  } else if (!props.selector) {
    missing = 'selector'
  } else if (!props.domain) {
    missing = 'domain'
  }

  if (missing) {
    if (props.domain) {
      conn.lognotice(this, `skipped: no ${missing} for ${props.domain}`)
    } else {
      conn.lognotice(this, `skipped: no ${missing}`)
    }
    return false
  }

  conn.logprotocol(
    this,
    `using selector: ${props.selector} at domain ${props.domain}`,
  )
  return true
}

/** @returns {string[]} lower-cased names of the headers to sign, always with from */
export function get_headers_to_sign() {
  if (!this.cfg?.sign?.headers) return ['from']

  const headers = this.cfg.sign.headers
    .toLowerCase()
    .replace(/\s+/g, '')
    .split(/[,;:]/)

  // From MUST be present
  if (!headers.includes('from')) headers.push('from')

  return headers
}

/**
 * @param {any} connection
 * @returns {string | undefined} the domain whose key should sign
 */
export function get_sender_domain(connection) {
  const txn = connection?.transaction
  if (!txn) return

  // fallback: use the Envelope FROM when From header parsing fails
  const envelope_domain = this.envelope_domain(connection, txn)

  // In case of forwarding, only use the Envelope
  if (txn.notes.forward) return envelope_domain
  if (!txn.header) return envelope_domain

  // The DKIM signing key should be aligned with the domain in the From
  // header (see DMARC). Try to parse the domain from there.
  // Use the raw header: RFC 2047 encoded-words exist so that specials like
  // commas survive inside a display-name.
  const from_hdr = txn.header.get('From')
  if (!from_hdr) return envelope_domain

  // The From header can contain multiple addresses and should be
  // parsed as described in RFC 2822 3.6.2.
  const addrs = this.parse_address_header(connection, from_hdr)
  if (!addrs || !addrs.length) return envelope_domain

  // If From has a single, resolvable address, we're done
  if (addrs.length === 1 && addrs[0].host) {
    return addrs[0].host.toLowerCase()
  }

  // Multiple addresses (or an unresolvable group): use the domain in the
  // Sender header, falling back to the Envelope.
  return this.sender_header_domain(connection, txn) ?? envelope_domain
}

/**
 * @param {any} connection
 * @param {any} txn
 * @returns {string | undefined}
 */
export function envelope_domain(connection, txn) {
  if (!txn.mail_from?.host) return
  try {
    return txn.mail_from.host.toLowerCase()
  } catch (e) {
    connection.logerror(this, e)
  }
}

/**
 * @param {any} connection
 * @param {string} hdr
 */
export function parse_address_header(connection, hdr) {
  try {
    return parseHeader(hdr)
  } catch (ignore) {
    connection.logerror(
      this,
      `@haraka/email-address failed to parse From header: ${hdr}`,
    )
  }
}

/**
 * @param {any} connection
 * @param {any} txn
 * @returns {string | undefined}
 */
export function sender_header_domain(connection, txn) {
  const sender = txn.header.get('Sender')
  if (!sender) return
  try {
    return parseHeader(sender)?.[0]?.host?.toLowerCase()
  } catch (e) {
    connection.logerror(this, e)
  }
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 * @returns {Promise<void>}
 */
export async function dkim_verify(next, connection) {
  if (!this.cfg.verify.enabled) return next()

  const txn = connection?.transaction
  if (!txn) return next()

  /** @type {[] | [number, string]} */
  let args = []
  try {
    args = await this.verify_message(connection, txn)
  } catch (err) {
    txn.results.add(this, { err: err.message })
  }
  // Defensive unpipe — see haraka/message-stream#22.
  txn.message_stream.unpipe()
  next(...args)
}

/**
 * @param {any} txn
 * @returns {Promise<SignatureResult[]>} one entry per DKIM-Signature
 */
export async function run_verify_stream(txn) {
  const { results } = await pipe_until_done(
    txn.message_stream,
    new DKIMVerifyStream(this.cfg.verify),
    { line_endings: '\r\n' },
  )
  return results
}

/**
 * Runs verification and records results.
 * @param {any} connection
 * @param {any} txn
 * @returns {Promise<[] | [number, string]>} the arguments for next()
 */
export async function verify_message(connection, txn) {
  const results = await this.run_verify_stream(txn)

  if (!results || results.length === 0) {
    txn.results.add(this, { skip: 'no/bad signature' })
    return [CONT, 'no/bad signature']
  }

  connection.logdebug(this, JSON.stringify(results))
  txn.notes.dkim_results = results // Store results for other plugins

  for (const res of results) {
    let res_err = ''
    if (res.error) res_err = ` (${res.error})`
    connection.auth_results(
      `dkim=${res.result}${res_err} header.i=${utils.auth_results_value(res.identity)} header.d=${utils.auth_results_value(res.domain)} header.s=${utils.auth_results_value(res.selector)}`,
    )
    const log = connection[`log${res.emit_log_level}`] ?? connection.loginfo
    log.call(
      connection,
      this,
      `identity="${res.identity}" domain="${res.domain}" selector="${res.selector}" result=${res.result}${res_err}`,
    )

    // save to ResultStore
    const rs_tidy = {
      domain: res.domain,
      identity: res.identity,
      selector: res.selector,
    }

    if (res.result === 'pass') rs_tidy.pass = res.domain
    if (res.result === 'fail') rs_tidy.fail = res.domain
    if (res.error) rs_tidy.err = res.error

    txn.results.add(this, rs_tidy)
  }

  return []
}
