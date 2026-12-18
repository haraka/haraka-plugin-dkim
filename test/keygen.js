import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import { promisify } from 'node:util'

const run = promisify(execFile)
const script = path.resolve('config/dkim_key_gen.sh')

const posix = process.platform !== 'win32'

async function hasSudo() {
  try {
    await run('sudo', ['-n', 'true'])
    return true
  } catch {
    return false
  }
}

describe('dkim_key_gen.sh', { skip: !posix && 'a POSIX shell script' }, () => {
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

  it('refuses a domain directory that already exists, and writes nothing into it', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dkim-keygen-'))
    try {
      const domain = path.join(dir, 'example.org')
      await fs.mkdir(domain)
      const target = path.join(dir, 'target')
      await fs.writeFile(target, 'keep')
      await fs.symlink(target, path.join(domain, 'dns'))
      await assert.rejects(
        run('sh', [script, 'example.org'], { cwd: dir }),
        /exists/,
      )
      assert.equal(await fs.readFile(target, 'utf8'), 'keep')
      assert.deepEqual(await fs.readdir(domain), ['dns'])
    } finally {
      await fs.rm(dir, { recursive: true, force: true })
    }
  })

  it('as root, gives the keys to another user', async (t) => {
    if (!(await hasSudo())) return t.skip('needs passwordless sudo')
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dkim-keygen-'))
    try {
      await run('sudo', ['-n', 'sh', script, 'example.org', 'nobody'], {
        cwd: dir,
      })
      const { stdout } = await run('id', ['-u', 'nobody'])
      const key = await fs.stat(path.join(dir, 'example.org', 'private'))
      // macOS prints nobody's uid as -2; stat reports it unsigned
      assert.equal(key.uid >>> 0, Number(stdout.trim()) >>> 0)
      assert.equal(key.mode & 0o777, 0o400)
    } finally {
      await run('sudo', ['-n', 'rm', '-rf', dir])
    }
  })
})
