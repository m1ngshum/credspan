import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import fs, { access, mkdtemp, readFile, readdir, stat, writeFile, rm } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encryptBackup, encryptProcessBackup, withVerifiedBackup, restoreProcessBackup } from './backup.mjs';

test('restore waits for child success and retires children after input or process failure', { timeout: 15000 }, async () => {
  const { spawn } = await import('node:child_process');
  const { PassThrough } = await import('node:stream');
  const { once } = await import('node:events');
  const launch = script => spawn(process.execPath, ['-e', script], { stdio: ['pipe', 'pipe', 'ignore'] });
  const success = launch("process.stdin.resume();process.stdin.on('end',()=>setTimeout(()=>process.exit(0),50))");
  await restoreProcessBackup(success, Readable.from('archive'));
  assert.equal(success.exitCode, 0);
  const nonzero = launch("process.stdin.resume();process.stdin.on('end',()=>process.exit(7))");
  await assert.rejects(restoreProcessBackup(nonzero, Readable.from('archive')), /Database restore failed/);
  assert.equal(nonzero.exitCode, 7);
  const missing = spawn('/nonexistent-credspan-restore-command', [], { stdio: ['pipe', 'ignore', 'ignore'] });
  let spawnClosed = false; missing.once('close', () => { spawnClosed = true; });
  await assert.rejects(restoreProcessBackup(missing, Readable.from('archive')), /Database restore failed/);
  assert.equal(spawnClosed, true);
  for (const failure of ['source', 'stdin']) {
    const child = launch("process.on('SIGTERM',()=>{});process.stdout.write('ready');setInterval(()=>{},1000)");
    try {
      await once(child.stdout, 'data'); child.stdout.destroy();
      const input = new PassThrough();
      let closed = false; child.once('close', () => { closed = true; });
      const restored = restoreProcessBackup(child, input);
      if (failure === 'source') input.destroy(Error('synthetic input failure'));
      else child.stdin.destroy(Error('synthetic stdin failure'));
      await assert.rejects(restored, /Database restore failed/);
      assert.equal(closed, true); assert.equal(child.signalCode, 'SIGKILL');
      assert.equal(input.destroyed, true); assert.equal(child.stdin.destroyed, true);
    } finally { child.kill('SIGKILL'); }
  }
});
test('backup is fully authenticated before restore callback and rejects wrong key or tamper', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'credspan-backup-test-')), key = randomBytes(32), original = randomBytes(100000);
  const path = join(directory, 'archive.enc'); let restorations = 0;
  try {
    await encryptBackup(Readable.from(original), key, path);
    await withVerifiedBackup(path, key, async verified => { restorations++; assert.deepEqual(await readFile(verified), original); });
    assert.equal(restorations, 1);
    await assert.rejects(withVerifiedBackup(path, randomBytes(32), async () => { restorations++; })); assert.equal(restorations, 1);
    const corrupted = await readFile(path); corrupted[30] ^= 1; await writeFile(path, corrupted);
    await assert.rejects(withVerifiedBackup(path, key, async () => { restorations++; })); assert.equal(restorations, 1);
    await assert.rejects(encryptBackup(Readable.from(original), key, path), /EEXIST/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('backup destination appears only after the export process succeeds', { timeout: 10000 }, async () => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-export-success-'));
  const destination = join(directory, 'archive.enc'), key = randomBytes(32);
  const child = spawn(process.execPath, ['-e', "process.on('message', () => process.exit(0)); process.stdout.end('synthetic archive')"], { stdio: ['ignore', 'pipe', 'ignore', 'ipc'] });
  const stdoutEnded = once(child.stdout, 'end');
  const backup = encryptProcessBackup(child, key, destination);
  try {
    await stdoutEnded;
    assert.equal(child.exitCode, null);
    await assert.rejects(access(destination), { code: 'ENOENT' });
    child.send('finish');
    await backup;
    assert.deepEqual(await readdir(directory), ['archive.enc']);
    assert.equal((await stat(destination)).mode & 0o777, 0o600);
    await withVerifiedBackup(destination, key, async path => {
      assert.equal(await readFile(path, 'utf8'), 'synthetic archive');
    });
  } finally {
    child.kill();
    await backup.catch(() => {});
    await rm(directory, { recursive: true, force: true });
  }
});

function mockFilesystem(t, method, implementation) {
  t.mock.method(fs, method, implementation);
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
}

test('backup refuses publication when the authentication tag puts the archive over 10 GiB', async t => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-export-limit-'));
  const open = fs.open;
  try {
    const child = spawn(process.execPath, ['-e', "process.stdout.end('archive')"]);
    const closed = once(child, 'close');
    mockFilesystem(t, 'open', async (...args) => {
      const file = await open(...args);
      t.mock.method(file, 'stat', async () => {
        await closed;
        return { size: 10 * 1024 ** 3 - 15 };
      });
      return file;
    });
    await assert.rejects(encryptProcessBackup(child, randomBytes(32), join(directory, 'archive.enc')), /before backup publication/);
    assert.equal(child.exitCode, 0);
    assert.deepEqual(await readdir(directory), []);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

for (const failure of ['stat', 'mkdtemp', 'chmod']) test(`backup verification cleans up after ${failure} failure`, async t => {
  const directory = await mkdtemp(join(tmpdir(), 'credspan-verify-test-'));
  const source = join(directory, 'archive.enc'), key = randomBytes(32);
  const open = fs.open, create = mkdtemp, error = Error('synthetic setup failure');
  const fail = async () => { throw error; };
  let encrypted, restored = false;
  try {
    await encryptBackup(Readable.from('archive'), key, source);
    mockFilesystem(t, 'open', async (...args) => {
      encrypted = await open(...args);
      if (failure === 'stat') t.mock.method(encrypted, 'stat', fail);
      return encrypted;
    });
    mockFilesystem(t, 'mkdtemp', failure === 'mkdtemp' ? fail : () => create(join(directory, 'verified-')));
    if (failure === 'chmod') mockFilesystem(t, 'chmod', fail);
    await assert.rejects(withVerifiedBackup(source, key, () => { restored = true; }), cause => cause === error);
    assert.equal(restored, false);
    assert.deepEqual(await readdir(directory), ['archive.enc']);
    assert.equal(encrypted.fd, -1);
  } finally {
    await encrypted?.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test('backup verification preserves chmod failure and warns when removal also fails', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'credspan-verify-test-'));
  const source = join(directory, 'archive.enc'), key = randomBytes(32);
  const create = mkdtemp, remove = rm, error = Error('synthetic chmod failure');
  const warn = t.mock.method(console, 'warn', () => {});
  try {
    await encryptBackup(Readable.from('archive'), key, source);
    const verified = await create(join(directory, 'verified-'));
    mockFilesystem(t, 'mkdtemp', async () => verified);
    mockFilesystem(t, 'chmod', async () => { throw error; });
    mockFilesystem(t, 'rm', async () => { throw Error('synthetic cleanup failure'); });
    await assert.rejects(withVerifiedBackup(source, key, assert.fail), cause => cause === error);
    assert.equal(fs.rm.mock.calls[0].arguments[0], verified);
    assert.equal(warn.mock.callCount(), 1);
    assert.ok(warn.mock.calls[0].arguments[0].includes(JSON.stringify(verified)));
  } finally { await remove(directory, { recursive: true, force: true }); }
});

for (const code of [0, 7]) test(`backup handles exporter exit ${code} before staging starts`, { timeout: 10000 }, async t => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-export-delay-'));
  const destination = join(directory, 'archive.enc'), key = randomBytes(32);
  const child = spawn(process.execPath, ['-e', `process.stdout.end(Buffer.alloc(4096, 42)); process.exitCode=${code}`], { stdio: ['ignore', 'pipe', 'ignore'] });
  const closed = once(child, 'close'), create = mkdtemp;
  mockFilesystem(t, 'mkdtemp', async prefix => { await closed; return create(prefix); });
  try {
    const backup = encryptProcessBackup(child, key, destination);
    if (code !== 0) {
      await assert.rejects(backup, /before backup publication/);
      assert.deepEqual(await readdir(directory), []);
      return;
    }
    await backup;
    const restored = await withVerifiedBackup(destination, key, path => readFile(path));
    assert.deepEqual(restored, Buffer.alloc(4096, 42));
  } finally { child.kill(); await rm(directory, { recursive: true, force: true }); }
});

test('cleanup failure after publication warns with the staging path and leaves a usable backup', async t => {
  const { spawn } = await import('node:child_process');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-export-cleanup-'));
  const destination = join(directory, 'archive.enc'), key = randomBytes(32);
  const warn = t.mock.method(console, 'warn', () => {});
  const remove = rm;
  mockFilesystem(t, 'rm', async (path, options) => {
    if (path.startsWith(join(directory, '.credspan-backup-'))) throw Error('synthetic cleanup failure');
    return remove(path, options);
  });
  try {
    const child = spawn(process.execPath, ['-e', "process.stdout.end('export')"], { stdio: ['ignore', 'pipe', 'ignore'] });
    await encryptProcessBackup(child, key, destination);
    const staging = (await readdir(directory)).find(name => name.startsWith('.credspan-backup-'));
    assert.ok(staging);
    assert.equal(warn.mock.callCount(), 1);
    const message = warn.mock.calls[0].arguments.join(' ');
    assert.match(message, /backup published/i);
    assert.ok(message.includes(join(directory, staging)));
    assert.equal(await withVerifiedBackup(destination, key, path => readFile(path, 'utf8')), 'export');
  } finally { await remove(directory, { recursive: true, force: true }); }
});

test('failed export emitting bytes leaves no encrypted archive and reaps its child', async () => {
  const { spawn } = await import('node:child_process');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-export-fail-'));
  try {
    const destination = join(directory, 'incomplete.enc');
    const child = spawn(process.execPath, ['-e', "process.stdout.write(Buffer.alloc(65536)); process.exitCode=1"], { stdio: ['ignore', 'pipe', 'ignore'] });
    await assert.rejects(encryptProcessBackup(child, randomBytes(32), destination));
    await assert.rejects(access(destination)); assert.equal(child.exitCode, 1);
    const empty = spawn(process.execPath, ['-e', ''], { stdio: ['ignore', 'pipe', 'ignore'] });
    await assert.rejects(encryptProcessBackup(empty, randomBytes(32), destination), /before backup publication/);
    assert.equal(empty.exitCode, 0);
    assert.deepEqual(await readdir(directory), []);
    await writeFile(destination, 'existing archive');
    const duplicate = spawn(process.execPath, ['-e', "process.stdout.write('export')"], { stdio: ['ignore', 'pipe', 'ignore'] });
    await assert.rejects(encryptProcessBackup(duplicate, randomBytes(32), destination));
    assert.equal(await readFile(destination, 'utf8'), 'existing archive');
    assert.deepEqual(await readdir(directory), ['incomplete.enc']);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
