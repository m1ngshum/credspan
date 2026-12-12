import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { open, unlink, mkdtemp, rm, chmod, link } from 'node:fs/promises';
import { PassThrough } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
const MAX_ARCHIVE_BYTES = 10 * 1024 ** 3;
const MAGIC = Buffer.from('CRDSPN01');
const keyCheck = key => { if (!Buffer.isBuffer(key) || key.length !== 32) throw Error('Backup key must be 32 random bytes'); };
export async function encryptBackup(input, key, destination) {
  keyCheck(key);
  const file = await open(destination, 'wx', 0o600);
  try {
    const nonce = randomBytes(12), header = Buffer.concat([MAGIC, nonce]);
    if ((await file.write(header)).bytesWritten !== header.length) throw Error('Incomplete backup header');
    const cipher = createCipheriv('aes-256-gcm', key, nonce); cipher.setAAD(MAGIC);
    // A failed exporter may have closed the buffer during file setup, before pipeline can observe it.
    if (input.destroyed) throw Error('Backup input closed before encryption');
    await pipeline(input, cipher, createWriteStream(destination, { fd: file.fd, autoClose: false, start: header.length }));
    const size = (await file.stat()).size;
    if (size === header.length) throw Error('Empty backup');
    const tag = cipher.getAuthTag();
    if (size + tag.length > MAX_ARCHIVE_BYTES) throw Error('Invalid backup size');
    if ((await file.write(tag, 0, tag.length, size)).bytesWritten !== tag.length) throw Error('Incomplete backup authentication tag'); await file.sync();
  } catch (error) { await unlink(destination).catch(() => {}); throw error; }
  finally { await file.close(); }
}
export async function withVerifiedBackup(source, key, restore) {
  keyCheck(key);
  const encrypted = await open(source, 'r');
  let directory, plaintext, restored = false;
  try {
    const info = await encrypted.stat();
    if (!info.isFile() || info.size < 36 || info.size > MAX_ARCHIVE_BYTES) throw Error('Invalid backup size');
    directory = await mkdtemp(join(tmpdir(), 'credspan-verified-backup-'));
    await chmod(directory, 0o700);
    const path = join(directory, 'archive.dump');
    const header = Buffer.alloc(20), tag = Buffer.alloc(16);
    await encrypted.read(header, 0, 20, 0); await encrypted.read(tag, 0, 16, info.size - 16);
    if (!header.subarray(0, 8).equals(MAGIC)) throw Error('Unsupported backup format');
    plaintext = await open(path, 'wx', 0o600);
    const decipher = createDecipheriv('aes-256-gcm', key, header.subarray(8)); decipher.setAAD(MAGIC); decipher.setAuthTag(tag);
    await pipeline(createReadStream(source, { fd: encrypted.fd, autoClose: false, start: 20, end: info.size - 17 }), decipher, createWriteStream(path, { fd: plaintext.fd, autoClose: false }));
    await plaintext.sync();
    // Only after decipher.final has authenticated the complete archive may a database mutation begin.
    const result = await restore(path);
    restored = true;
    return result;
  } finally {
    await Promise.allSettled([plaintext?.close(), encrypted.close()]);
    if (directory) {
      try { await rm(directory, { recursive: true, force: true }); }
      catch (error) {
        if (restored) throw error;
        console.warn(`Backup verification cleanup failed. Remove directory ${JSON.stringify(directory)} manually.`);
      }
    }
  }
}

export async function encryptProcessBackup(child, key, destination) {
  const closed = new Promise(resolve => child.once('close', resolve));
  const completed = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', code => code === 0 ? resolve() : reject(Error('Database export failed')));
  });
  // Node can drain unconsumed stdout on child exit while staging is still pending.
  const output = new PassThrough();
  const buffered = pipeline(child.stdout, output);
  let stagingDirectory, published = false;
  const encrypted = mkdtemp(join(dirname(destination), '.credspan-backup-')).then(async directory => {
    stagingDirectory = directory;
    const archive = join(directory, 'archive.enc');
    await encryptBackup(output, key, archive);
    return archive;
  });
  try {
    const [archive] = await Promise.all([encrypted, buffered, completed]);
    // Publish the completed archive atomically without replacing an existing destination.
    await link(archive, destination);
    published = true;
  } catch {
    child.kill('SIGTERM'); child.stdout.destroy(); output.destroy();
    const timer = setTimeout(() => child.kill('SIGKILL'), 1000); timer.unref();
    try { await Promise.allSettled([encrypted, buffered, completed, closed]); } finally { clearTimeout(timer); }
    throw Error('Database export failed before backup publication');
  } finally {
    if (stagingDirectory) {
      try { await rm(stagingDirectory, { recursive: true, force: true }); }
      catch {
        console.warn(`${published ? 'Backup published' : 'Backup failed'}. Remove staging directory ${JSON.stringify(stagingDirectory)} manually.`);
      }
    }
  }
}

export async function restoreProcessBackup(child, input) {
  const closed = new Promise(resolve => child.once('close', resolve));
  const completed = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', code => code === 0 ? resolve() : reject(Error('Database restore failed')));
  });
  const piped = pipeline(input, child.stdin);
  try { await Promise.all([piped, completed]); }
  catch {
    input.destroy(); child.stdin.destroy(); child.kill('SIGTERM');
    const timer = setTimeout(() => child.kill('SIGKILL'), 1000); timer.unref();
    try { await Promise.allSettled([piped, completed, closed]); } finally { clearTimeout(timer); }
    throw Error('Database restore failed; inspect the fenced target before retrying');
  }
}
