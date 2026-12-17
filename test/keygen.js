import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import { promisify } from 'node:util'

const run = promisify(execFile)
const script = path.resolve('config/dkim_key_gen.sh')

describe('dkim_key_gen.sh', () => {
  it('gives the keys to the user named last', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dkim-keygen-'))
    try {
      const user = os.userInfo().username
      await run('sh', [script, 'example.org', user], { cwd: dir })
      const key = await fs.stat(path.join(dir, 'example.org', 'private'))
      assert.equal(key.uid, os.userInfo().uid)
      assert.equal(key.mode & 0o777, 0o400)
      const dns = await fs.readFile(
        path.join(dir, 'example.org', 'dns'),
        'utf8',
      )
      assert.match(dns, /v=DKIM1;p=/)
    } finally {
      await fs.rm(dir, { recursive: true, force: true })
    }
  })

  it('fails when the user does not exist', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dkim-keygen-'))
    try {
      await assert.rejects(
        run('sh', [script, 'example.org', 'no-such-user-dkim'], { cwd: dir }),
      )
    } finally {
      await fs.rm(dir, { recursive: true, force: true })
    }
  })
})
