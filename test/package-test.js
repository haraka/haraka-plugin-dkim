import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-dkim')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.dkim_verify, 'function')
    assert.equal(typeof plugin.hook_pre_send_trans_email, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-dkim')
    const esm = await import('haraka-plugin-dkim')
    assert.equal(plugin.dkim_verify, esm.dkim_verify)
  })

  it('exposes the DKIM library', async () => {
    const dkim = await import('haraka-plugin-dkim/lib/dkim')
    assert.equal(typeof dkim.DKIMObject, 'function')
    assert.equal(typeof dkim.DKIMSignStream, 'function')
    assert.equal(typeof dkim.DKIMVerifyStream, 'function')
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-dkim/lib/dkim-object.js'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
