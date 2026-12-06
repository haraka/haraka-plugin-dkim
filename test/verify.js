import assert from 'node:assert/strict'
import { describe, it, mock, afterEach } from 'node:test'
import crypto from 'node:crypto'
import dns from 'node:dns'
import fs from 'node:fs'
import path from 'node:path'

import { Header } from '@haraka/email-message'

import { DKIMObject, DKIMSignStream, DKIMVerifyStream } from '../lib/dkim.js'

// ─── Fixtures ────────────────────────────────────────────────────────────────

const rsa1280PrivateKey = fs.readFileSync(
  path.join(import.meta.dirname, 'fixtures', 'rsa1280.private.pem'),
  'utf8',
)
const rsa1280PublicKeyDer = fs
  .readFileSync(
    path.join(import.meta.dirname, 'fixtures', 'rsa1280.public.der.b64'),
    'utf8',
  )
  .trim()

// SHA-256 of '\r\n' — the body hash for an empty body under simple canonicalization.
// Using this as bh= lets DKIMObject reach DNS without a real signed message.
const EMPTY_BH = 'frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY='

// ─── Helpers ─────────────────────────────────────────────────────────────────

function makeDkimHeader(overrides = {}) {
  const tags = {
    v: '1',
    a: 'rsa-sha256',
    d: 'example.com',
    s: 'test',
    h: 'from',
    bh: 'dGVzdA==',
    b: 'dGVzdA==',
    ...overrides,
  }
  return `DKIM-Signature: ${Object.entries(tags)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ')}`
}

// Sign an email and return the full signed email string
async function buildSignedEmail(headerLines, body, headersList) {
  const emailStr = `${headerLines.join('\r\n')}\r\n\r\n${body}`
  const header = new Header()
  header.parse(headerLines)

  const props = {
    selector: 'testkey',
    domain: 'example.com',
    private_key: rsa1280PrivateKey,
    headers: headersList,
  }

  const signer = new DKIMSignStream(props, header)
  signer.end(Buffer.from(emailStr))
  return `DKIM-Signature: ${await signer.done}\r\n${emailStr}`
}

function verify(email, opts = { timeout: 5 }) {
  const verifier = new DKIMVerifyStream(opts)
  verifier.end(Buffer.from(email))
  return verifier.done
}

function mockTxt(record) {
  mock.method(dns.promises, 'resolveTxt', async () => [[record]])
}

// Run a DKIMObject to completion with empty-body trick (reaches DNS path).
async function runDkimObjectToDns(headerOverrides, dnsResponse) {
  const header = makeDkimHeader({
    bh: EMPTY_BH,
    b: 'dGVzdA==',
    ...headerOverrides,
  })

  mock.method(dns.promises, 'resolveTxt', async () => {
    if (dnsResponse instanceof Error) throw dnsResponse
    return dnsResponse
  })

  const obj = new DKIMObject(header, {}, { timeout: 5 })
  obj.end()
  return { result: await obj.done }
}

afterEach(() => {
  mock.restoreAll()
})

// ─── DKIMObject field validation (RFC 6376 §6.1.1 — fires before DNS) ────────

describe('DKIMObject field validation', () => {
  const emptyIdx = {}

  // the constructor settles invalid signatures before any DNS lookup
  function settle(header) {
    const obj = new DKIMObject(header, emptyIdx, { timeout: 5 })
    return obj.settled ? obj.done : undefined
  }

  function validate(headerOverrides) {
    return settle(makeDkimHeader(headerOverrides))
  }

  describe('v= (version)', () => {
    it('missing v= produces invalid', async () => {
      // Remove v= by building the header manually
      const header =
        'DKIM-Signature: a=rsa-sha256; d=example.com; s=test; h=from; bh=dGVzdA==; b=dGVzdA=='
      const result = await settle(header)
      assert.ok(result, 'must settle before DNS')
      assert.equal(result.result, 'invalid')
    })

    it('wrong version (v=2) produces invalid', async () => {
      const r = await validate({ v: '2' })
      assert.ok(r, 'must settle before DNS')
      assert.equal(r.result, 'invalid')
    })
  })

  describe('l= (body length tag)', () => {
    it('l= tag produces invalid (not none)', async () => {
      // 'none' semantically means no signature; but the signature IS present.
      // RFC 6376 §3.5: l= is dangerous and rejected by this implementation.
      const r = await validate({ l: '100' })
      assert.ok(r, 'must settle before DNS')
      assert.equal(
        r.result,
        'invalid',
        `l= should produce 'invalid', got '${r?.result}'`,
      )
    })
  })

  describe('a= (algorithm)', () => {
    it('rsa-sha1 produces invalid (RFC 8301 §3.2)', async () => {
      const r = await validate({ a: 'rsa-sha1' })
      assert.ok(r, 'must settle before DNS')
      assert.equal(r.result, 'invalid', `rsa-sha1 must be rejected`)
    })

    it('unknown algorithm produces invalid', async () => {
      const r = await validate({ a: 'rsa-sha512' })
      assert.ok(r, 'must settle before DNS')
      assert.equal(r.result, 'invalid')
    })

    it('missing a= produces invalid', async () => {
      const header =
        'DKIM-Signature: v=1; d=example.com; s=test; h=from; bh=dGVzdA==; b=dGVzdA=='
      const result = await settle(header)
      assert.ok(result)
      assert.equal(result.result, 'invalid')
    })
  })

  describe('required tags', () => {
    it('missing b= produces invalid', async () => {
      const header =
        'DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=test; h=from; bh=dGVzdA=='
      const result = await settle(header)
      assert.ok(result)
      assert.equal(result.result, 'invalid')
    })

    it('missing bh= produces invalid', async () => {
      const header =
        'DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=test; h=from; b=dGVzdA=='
      const result = await settle(header)
      assert.ok(result)
      assert.equal(result.result, 'invalid')
    })

    it('missing d= produces invalid', async () => {
      const header =
        'DKIM-Signature: v=1; a=rsa-sha256; s=test; h=from; bh=dGVzdA==; b=dGVzdA=='
      const result = await settle(header)
      assert.ok(result)
      assert.equal(result.result, 'invalid')
    })

    it('missing h= produces invalid', async () => {
      const header =
        'DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=test; bh=dGVzdA==; b=dGVzdA=='
      const result = await settle(header)
      assert.ok(result)
      assert.equal(result.result, 'invalid')
    })

    it('h= without From produces invalid', async () => {
      const r = await validate({ h: 'subject:date' })
      assert.ok(r)
      assert.equal(r.result, 'invalid')
    })
  })

  describe('tag-list', () => {
    it('a duplicate tag produces invalid (RFC 6376 §3.2)', async () => {
      const r = await settle(`${makeDkimHeader()}; d=example.net`)
      assert.equal(r.result, 'invalid')
      assert.equal(r.error, 'duplicate tag d')
    })

    it('treats U+2028 in the header as whitespace', async () => {
      const r = settle(
        'DKIM-Signature: v=1; a=rsa-sha256;\u2028 d=example.com; s=test; h=from; bh=dGVzdA==; b=dGVzdA==',
      )
      assert.equal(r, undefined)
    })

    it('unknown c= produces invalid', async () => {
      const r = await validate({ c: 'foo/bar' })
      assert.equal(r.result, 'invalid')
      assert.equal(r.error, 'unknown canonicalization')
    })

    it('c=relaxed (header only) is accepted', async () => {
      assert.equal(await validate({ c: 'relaxed' }), undefined)
    })
  })

  describe('q= (query method)', () => {
    it('q=dns/txt is accepted (not settled before DNS)', async () => {
      const r = await validate({ q: 'dns/txt' })
      assert.equal(r, undefined, 'valid q= must not settle before DNS')
    })

    it('unsupported q= method produces invalid', async () => {
      const r = await validate({ q: 'other/method' })
      assert.ok(r)
      assert.equal(r.result, 'invalid')
    })
  })

  describe('i= (signing identity)', () => {
    it('i=@d is valid', async () => {
      const r = await validate({ i: '@example.com' })
      assert.equal(r, undefined, 'i=@d must be valid')
    })

    it('i=user@d is valid', async () => {
      const r = await validate({ i: 'user@example.com' })
      assert.equal(r, undefined)
    })

    it('i=user@subdomain.d is valid (subdomain)', async () => {
      const r = await validate({ i: 'user@sub.example.com' })
      assert.equal(r, undefined)
    })

    it('i= with different domain produces invalid', async () => {
      const r = await validate({ i: 'user@other.com' })
      assert.ok(r)
      assert.equal(r.result, 'invalid')
    })

    it('i= that ends with d= but is not a subdomain produces invalid', async () => {
      // '@evilexample.com' ends with 'example.com' but prevChar is not '@' or '.'
      const r = await validate({ i: '@evilexample.com' })
      assert.ok(r)
      assert.equal(r.result, 'invalid')
    })
  })

  describe('t= (signature timestamp)', () => {
    it('future t= produces invalid', async () => {
      const future = Math.floor(Date.now() / 1000) + 86400
      const r = await validate({ t: String(future) })
      assert.ok(r)
      assert.equal(r.result, 'invalid')
    })

    it('past t= is accepted', async () => {
      const past = Math.floor(Date.now() / 1000) - 86400
      const r = await validate({ t: String(past) })
      assert.equal(r, undefined)
    })
  })

  describe('x= (expiration)', () => {
    it('expired x= produces invalid', async () => {
      const past = Math.floor(Date.now() / 1000) - 86400
      const r = await validate({ x: String(past) })
      assert.ok(r)
      assert.equal(r.result, 'invalid')
    })

    it('x= before t= (expiry < creation) produces invalid', async () => {
      const now = Math.floor(Date.now() / 1000)
      const r = await validate({ t: String(now - 100), x: String(now - 200) })
      assert.ok(r)
      assert.equal(r.result, 'invalid')
    })

    it('future x= with past t= is accepted', async () => {
      const now = Math.floor(Date.now() / 1000)
      const r = await validate({ t: String(now - 100), x: String(now + 86400) })
      assert.equal(r, undefined)
    })
  })

  describe('c= (canonicalization)', () => {
    it('c=relaxed/relaxed sets both canon modes without error', async () => {
      const r = await validate({ c: 'relaxed/relaxed' })
      assert.equal(r, undefined)
    })

    it('c=simple/simple sets both canon modes without error', async () => {
      const r = await validate({ c: 'simple/simple' })
      assert.equal(r, undefined)
    })
  })
})

// ─── DNS record validation (DKIMObject reaching the DNS path) ────────────────
// Tests use the empty-body-hash trick: bh=SHA256('\r\n') so body hash matches
// without needing a real signed message, allowing testing of DNS-path logic.

describe('DNS record validation', () => {
  it('NXDOMAIN produces invalid', async () => {
    const nxErr = Object.assign(new Error('NXDOMAIN'), { code: dns.NXDOMAIN })
    const { result } = await runDkimObjectToDns({}, nxErr)
    assert.equal(result.result, 'invalid')
  })

  it('NOTFOUND produces invalid', async () => {
    const err = Object.assign(new Error('NOTFOUND'), { code: dns.NOTFOUND })
    const { result } = await runDkimObjectToDns({}, err)
    assert.equal(result.result, 'invalid')
  })

  it('NODATA produces invalid', async () => {
    const err = Object.assign(new Error('NODATA'), { code: dns.NODATA })
    const { result } = await runDkimObjectToDns({}, err)
    assert.equal(result.result, 'invalid')
  })

  it('transient DNS error produces tempfail', async () => {
    const err = Object.assign(new Error('SERVFAIL'), { code: 'ESERVFAIL' })
    const { result } = await runDkimObjectToDns({}, err)
    assert.equal(result.result, 'tempfail')
  })

  it('empty DNS response produces invalid', async () => {
    const { result } = await runDkimObjectToDns({}, [])
    assert.equal(result.result, 'invalid')
  })

  it('multiple TXT records produce invalid', async () => {
    const { result } = await runDkimObjectToDns({}, [
      ['v=DKIM1; k=rsa; p=' + rsa1280PublicKeyDer],
      ['v=DKIM1; k=rsa; p=' + rsa1280PublicKeyDer],
    ])
    assert.equal(result.result, 'invalid')
  })

  describe('p= (public key)', () => {
    it('empty p= (revoked key) produces invalid', async () => {
      const { result } = await runDkimObjectToDns({}, [['v=DKIM1; k=rsa; p=']])
      assert.equal(result.result, 'invalid')
    })

    it('p= value with base64 = padding is parsed correctly', async () => {
      // Regression test: element.split('=') truncated base64 padding.
      assert.ok(
        rsa1280PublicKeyDer.endsWith('='),
        'test premise: DER must have = padding',
      )
      const signedEmail = await buildSignedEmail(
        ['From: test@example.com'],
        'Hello world\r\n',
        ['from'],
      )
      mockTxt('v=DKIM1; k=rsa; p=' + rsa1280PublicKeyDer)

      const { result } = await verify(signedEmail)
      assert.equal(
        result,
        'pass',
        `p= with '=' padding must verify as pass; got '${result}'. ` +
          `Regression: split('=') drops base64 padding.`,
      )
    })
  })

  describe('v= (DNS record version)', () => {
    it('wrong DNS v= produces invalid', async () => {
      const { result } = await runDkimObjectToDns({}, [
        ['v=DKIM2; k=rsa; p=' + rsa1280PublicKeyDer],
      ])
      assert.equal(result.result, 'invalid')
    })
  })

  describe('k= (key type)', () => {
    it('k=rsa matches rsa-sha256 signature', async () => {
      const signedEmail = await buildSignedEmail(
        ['From: test@example.com'],
        'Hello world\r\n',
        ['from'],
      )
      mockTxt('v=DKIM1; k=rsa; p=' + rsa1280PublicKeyDer)
      const { result } = await verify(signedEmail)
      assert.equal(result, 'pass')
    })

    it('k= mismatch produces invalid', async () => {
      // a=rsa-sha256 but DNS says k=ec
      const { result } = await runDkimObjectToDns({}, [
        ['v=DKIM1; k=ec; p=' + rsa1280PublicKeyDer],
      ])
      assert.equal(result.result, 'invalid')
    })
  })

  describe('h= (acceptable hash algorithms in DNS record)', () => {
    it('hash algorithm in single-value h= list produces pass', async () => {
      const signedEmail = await buildSignedEmail(
        ['From: test@example.com'],
        'Hello world\r\n',
        ['from'],
      )
      mockTxt('v=DKIM1; k=rsa; h=sha256; p=' + rsa1280PublicKeyDer)
      const { result } = await verify(signedEmail)
      assert.equal(result, 'pass')
    })

    it('hash algorithm in multi-value h= list produces pass', async () => {
      // Regression: old code checked if each h= value was a substring of a=,
      // so h=sha256:sha512 failed because 'sha512' is not in 'rsa-sha256'.
      const signedEmail = await buildSignedEmail(
        ['From: test@example.com'],
        'Hello world\r\n',
        ['from'],
      )
      mockTxt('v=DKIM1; k=rsa; h=sha256:sha512; p=' + rsa1280PublicKeyDer)
      const { result } = await verify(signedEmail)
      assert.equal(
        result,
        'pass',
        `sha256 is in [sha256, sha512]; expected pass, got '${result}'`,
      )
    })

    it('hash algorithm not in h= list produces invalid', async () => {
      const signedEmail = await buildSignedEmail(
        ['From: test@example.com'],
        'Hello world\r\n',
        ['from'],
      )
      // Only sha1 is acceptable; signature uses sha256
      mockTxt('v=DKIM1; k=rsa; h=sha1; p=' + rsa1280PublicKeyDer)
      const { result } = await verify(signedEmail)
      assert.equal(
        result,
        'invalid',
        `sha256 not in h=sha1; expected invalid, got '${result}'`,
      )
    })
  })

  describe('g= (granularity)', () => {
    it('g=* (wildcard) matches any local part', async () => {
      const signedEmail = await buildSignedEmail(
        ['From: test@example.com'],
        'Hello\r\n',
        ['from'],
      )
      mockTxt('v=DKIM1; k=rsa; g=*; p=' + rsa1280PublicKeyDer)
      const { result } = await verify(signedEmail)
      assert.equal(result, 'pass')
    })

    it('g= pattern mismatch produces invalid', async () => {
      // i=@example.com (default), g=admin — '@' does not match '^admin@'
      const { result } = await runDkimObjectToDns({}, [
        ['v=DKIM1; k=rsa; g=admin; p=' + rsa1280PublicKeyDer],
      ])
      assert.equal(result.result, 'invalid')
    })
  })

  describe('t= (DNS flags)', () => {
    it('t=y (test mode) flag does not cause premature rejection', async () => {
      // t=y means the domain owner is testing DKIM; verification continues normally.
      // With a dummy b= the crypto verify fails → 'fail', not 'invalid'.
      const { result } = await runDkimObjectToDns({}, [
        ['v=DKIM1; k=rsa; t=y; p=' + rsa1280PublicKeyDer],
      ])
      // Result is either 'pass' or 'fail' (crypto) but NOT 'invalid' (premature rejection)
      assert.notEqual(result.result, 'invalid', 't=y must not cause invalid')
    })

    it('t=s (strict) flag: subdomain i= produces invalid', async () => {
      // With t=s, i= local domain must exactly match d=, not merely be a subdomain.
      // i=user@sub.example.com, d=example.com → 'sub.example.com' !== 'example.com' → invalid
      const { result } = await runDkimObjectToDns(
        { i: 'user@sub.example.com' },
        [['v=DKIM1; k=rsa; t=s; p=' + rsa1280PublicKeyDer]],
      )
      assert.equal(result.result, 'invalid')
    })

    it('t=s (strict) flag: exact domain i= is accepted', async () => {
      // i=@example.com, d=example.com → after '@' gives 'example.com' === d → passes t=s
      // Crypto verify fails (dummy b=) → 'fail', not 'invalid'
      const { result } = await runDkimObjectToDns({ i: '@example.com' }, [
        ['v=DKIM1; k=rsa; t=s; p=' + rsa1280PublicKeyDer],
      ])
      assert.notEqual(
        result.result,
        'invalid',
        't=s with exact domain must not produce invalid',
      )
    })
  })
})

// ─── DKIMVerifyStream flow tests ──────────────────────────────────────────────

const BAD_SIG =
  'DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=badsig; ' +
  'h=from; bh=dGVzdA==; b=dGVzdA==\r\n'

function mockKeyForTestkey() {
  mock.method(dns.promises, 'resolveTxt', async (name) => {
    if (name.startsWith('testkey.')) {
      return [['v=DKIM1; k=rsa; p=' + rsa1280PublicKeyDer]]
    }
    throw Object.assign(new Error('NXDOMAIN'), { code: dns.NXDOMAIN })
  })
}

describe('DKIMVerifyStream', () => {
  it('email with no DKIM-Signature header produces result none', async () => {
    const email = 'From: test@example.com\r\n\r\nHello world\r\n'
    const { result, results } = await verify(email)
    assert.equal(result, 'none')
    assert.deepEqual(results, [])
  })

  it('resolves at the end of the headers when there is no signature', async () => {
    const verifier = new DKIMVerifyStream({ timeout: 5 })
    verifier.write(Buffer.from('From: test@example.com\r\n\r\nHello'))
    assert.deepEqual(await verifier.done, { result: 'none', results: [] })
  })

  it('result aggregation: pass then fail yields overall pass', async () => {
    // Regression: the priority loop could overwrite 'pass' with a later 'fail'.
    // RFC 6376 §6.1: the most favorable result across all signatures must be used.
    //
    // The GOOD signature is first (testkey); the BAD signature has a wrong body
    // hash so it fails before any DNS call.  With the bug, 'fail' would overwrite
    // the earlier 'pass'.
    const signedEmail = await buildSignedEmail(
      ['From: test@example.com'],
      'Hello world\r\n',
      ['from'],
    )
    // Insert bad signature AFTER the good one so good sig is processed first
    const twoSigEmail = signedEmail.replace(
      '\r\nFrom: test@example.com',
      `\r\n${BAD_SIG}From: test@example.com`,
    )
    mockKeyForTestkey()

    const { result, results } = await verify(twoSigEmail)
    assert.equal(
      result,
      'pass',
      `A passing signature must not be overridden by a later failing one; got '${result}'`,
    )
    assert.deepEqual(
      results.map((r) => r.result),
      ['pass', 'fail'],
    )
  })

  it('result aggregation: fail then pass yields overall pass', async () => {
    // Complementary to the above: good signature comes SECOND.
    const signedEmail = await buildSignedEmail(
      ['From: test@example.com'],
      'Hello world\r\n',
      ['from'],
    )
    mockKeyForTestkey()

    const { result } = await verify(BAD_SIG + signedEmail)
    assert.equal(
      result,
      'pass',
      `pass must win regardless of order; got '${result}'`,
    )
  })

  it('two signatures with wrong body hashes both produce fail overall', async () => {
    // Body hash mismatch fires before DNS → 'fail' (not 'invalid').
    const badSig1 =
      'DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=bad1; h=from; bh=dGVzdA==; b=dGVzdA==\r\n'
    const badSig2 =
      'DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=bad2; h=from; bh=dGVzdA==; b=dGVzdA==\r\n'
    const email = `${badSig1}${badSig2}From: test@example.com\r\n\r\nHello\r\n`

    const { result, results } = await verify(email)
    assert.equal(result, 'fail')
    assert.equal(results[0].error, 'body hash did not verify')
  })

  it('evaluates signatures when the headers end without a line ending', async () => {
    const { result, results } = await verify(`${BAD_SIG}From: test@example.com`)
    assert.equal(result, 'fail')
    assert.equal(results.length, 1)
  })

  it('a malformed signature does not hide a valid one', async () => {
    const signedEmail = await buildSignedEmail(
      ['From: test@example.com'],
      'Hello world\r\n',
      ['from'],
    )
    mockKeyForTestkey()
    const { result, results } = await verify(
      'DKIM-Signature: v=1;\u2028 a=rsa-sha256; d=example.com\r\n' +
        signedEmail,
    )
    assert.equal(result, 'pass')
    assert.equal(results.length, 2)
  })

  it('rejects with the error it is destroyed with, without crashing', async () => {
    const verifier = new DKIMVerifyStream({ timeout: 5 })
    verifier.destroy(new Error('spool read failed'))
    await assert.rejects(verifier.done, { message: 'spool read failed' })
  })

  it('tags signature errors with sigerror_log_level', async () => {
    const { results } = await verify(
      `${BAD_SIG}From: test@example.com\r\n\r\nHello\r\n`,
      { timeout: 5, sigerror_log_level: 'notice' },
    )
    assert.equal(results[0].emit_log_level, 'notice')
  })

  it('rejects when destroyed before the end', async () => {
    const verifier = new DKIMVerifyStream({ timeout: 5 })
    verifier.write(Buffer.from('From: test@example.com\r\n'))
    verifier.destroy()
    await assert.rejects(verifier.done, { message: 'Stream destroyed' })
  })

  it('emits finish after done resolves', async () => {
    const verifier = new DKIMVerifyStream({ timeout: 5 })
    let settled = false
    verifier.done.then(() => (settled = true))
    const finished = new Promise((resolve) => verifier.on('finish', resolve))
    verifier.end(Buffer.from(`${BAD_SIG}From: a@example.com\r\n\r\nHi\r\n`))
    await finished
    assert.equal(settled, true)
  })
})

describe('MAX_HEADER_SIZE', () => {
  afterEach(() => {
    delete process.env.MAX_HEADER_SIZE
  })

  it('rejects headers exceeding MAX_HEADER_SIZE', async () => {
    process.env.MAX_HEADER_SIZE = '100'
    const verifier = new DKIMVerifyStream({})
    verifier.write(Buffer.from('X-Large: ' + 'a'.repeat(200) + '\r\n'))
    await assert.rejects(verifier.done, {
      message: 'maximum header size exceeded',
    })
  })
})

describe('Ed25519 Support (RFC 8463)', () => {
  it('verifies an Ed25519 signature', async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
    const pubKeyBase64 = publicKey
      .export({ type: 'spki', format: 'der' })
      .toString('base64')

    const header = 'From: <user@example.com>\r\n'
    const body = 'Hello World\r\n'

    const bh = crypto.createHash('sha256').update(body).digest('base64')

    // Manually construct DKIM-Signature for ed25519-sha256
    const dkimHeaderPartial = `v=1; a=ed25519-sha256; c=relaxed/simple; d=example.com; s=ed25519; h=from; bh=${bh}; b=`

    // Use the actual implementation's canonicalization
    const dkimObj = Object.create(DKIMObject.prototype)
    const canonHeader = dkimObj.header_canon_relaxed(header)

    let canonDkimSig = dkimObj.header_canon_relaxed(
      `DKIM-Signature: ${dkimHeaderPartial}`,
    )
    canonDkimSig = canonDkimSig.replace(/\r\n$/, '') // implementation removes trailing CRLF

    const dataToSign = Buffer.from(canonHeader + canonDkimSig)
    const signature = crypto
      .sign(null, dataToSign, privateKey)
      .toString('base64')

    const fullDkimHeader = `DKIM-Signature: ${dkimHeaderPartial}${signature}\r\n`
    const fullEmail = `${fullDkimHeader}${header}\r\n${body}`

    mock.method(dns.promises, 'resolveTxt', async (name) => {
      assert.equal(name, 'ed25519._domainkey.example.com')
      return [['v=DKIM1; k=ed25519; p=' + pubKeyBase64]]
    })

    const { result, results } = await verify(fullEmail, {})
    assert.equal(result, 'pass')
    assert.equal(results[0].result, 'pass')
  })
})
