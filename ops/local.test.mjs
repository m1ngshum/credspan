import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
test('invalid backup key fails before Docker is launched', async () => {
  const { backup } = await import('./local.mjs');
  const { mkdtemp, mkdir, writeFile, rm } = await import('node:fs/promises');
  const { tmpdir, userInfo } = await import('node:os'); const { join } = await import('node:path');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-backup-key-'));
  try {
    await mkdir(join(directory, 'secrets'));
    await writeFile(join(directory, 'secrets', 'backup_key'), 'invalid', { mode: 0o600 });
    await assert.rejects(backup({ directory, uid: userInfo().uid }, join(directory, 'archive')), /Invalid backup key/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
test('remote Docker overrides fail before any daemon request or apply', () => {
  for (const endpoint of ['tcp://example.invalid:2376', 'ssh://example.invalid']) {
    assert.throws(() => execFileSync(process.execPath, ['--input-type=module', '-e', "import {dockerBoundary} from './ops/local.mjs';dockerBoundary()"], { cwd: new URL('..', import.meta.url), env: { ...process.env, DOCKER_HOST: endpoint }, stdio: ['ignore', 'pipe', 'pipe'] }));
  }
});

test('initialization rejects names that cannot be reopened by load before Docker or writes', async () => {
  const { init } = await import('./local.mjs');
  for (const name of ['example', 'credspan-', 'credspan-' + 'x'.repeat(32)]) {
    await assert.rejects(init('/unused-invalid-project', { name, image: 'sha256:' + 'a'.repeat(64) }), /Invalid local target/);
  }
});

test('internal deployment UUID rejects invalid format/version before any mutation', async () => {
  const { init } = await import('./local.mjs');
  const { mkdtemp, access, rm } = await import('node:fs/promises'); const { tmpdir } = await import('node:os'); const { join } = await import('node:path');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-invalid-uuid-'));
  try {
    for (const deploymentId of ['not-a-uuid', '00000000-0000-1000-8000-000000000000', '00000000-0000-4000-0000-000000000000']) {
      const target = join(directory, 'must-not-exist');
      await assert.rejects(init(target, { name: 'credspan-invalid-uuid', image: 'sha256:' + 'a'.repeat(64), deploymentId }), /Invalid local target/);
      await assert.rejects(access(target));
    }
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('wallet preflight requires current patch and OS package labels before initialization writes', async () => {
  const { mkdtemp, readFile, writeFile, access, rm } = await import('node:fs/promises'); const { tmpdir } = await import('node:os'); const { join } = await import('node:path');
  const directory = await mkdtemp(join(tmpdir(), 'credspan-old-peer-'));
  try {
    await writeFile(join(directory, 'docker'), `#!${process.execPath}
const args = process.argv.slice(4);
if (args[0] === 'ps' || (['volume', 'network'].includes(args[0]) && args[1] === 'ls')) process.exit(0);
if (args[0] !== 'image' || args[1] !== 'inspect' || args.at(-1) !== '{{json .}}') process.exit(9);
console.log(JSON.stringify({ Id: 'sha256:' + 'a'.repeat(64), Config: { Labels: JSON.parse(process.env.PEER_LABELS) } }));
`, { mode: 0o700 });
    const { walletPackages } = JSON.parse(await readFile(new URL('./images.json', import.meta.url), 'utf8'));
    const labels = {
      'credspan.probe.patch.sha256': 'ed059fd9f91f8b371c2c35839ed5a350185ebea16d346054d286db83e05e73aa',
      'credspan.dependencies.patch.sha256': '32cb0096a32693e17674038caa316605822c4b879e9cf5fad41008ea50b33041',
      'credspan.os.packages': walletPackages,
    };
    const run = (script, peerLabels) => execFileSync(process.execPath, ['--input-type=module', '-e', script], {
      cwd: new URL('..', import.meta.url),
      env: { ...process.env, PATH: directory + ':' + process.env.PATH, DOCKER_HOST: 'unix:///fixture/docker.sock', PEER_LABELS: JSON.stringify(peerLabels) },
      encoding: 'utf8',
    }).trim();
    const cases = [
      { 'credspan.os.packages': undefined },
      { 'credspan.os.packages': walletPackages.replace(/\blibc6=\S+/, 'libc6=2.43-2ubuntu2.7') },
      { 'credspan.dependencies.patch.sha256': undefined },
      { 'credspan.dependencies.patch.sha256': 'outdated-dependency-patch' },
    ];
    for (const [index, overrides] of cases.entries()) {
      const target = join(directory, 'project-' + index);
      const script = `import {init} from './ops/local.mjs';try { await init(${JSON.stringify(target)}, {image:'sha256:'+'a'.repeat(64)}); } catch(error) { console.log(error.message); }`;
      assert.match(run(script, { ...labels, ...overrides }), /^Unqualified wallet peer/);
      await assert.rejects(access(target), { code: 'ENOENT' });
    }
    assert.equal(run("import {qualifiedWalletImage} from './ops/local.mjs';console.log(qualifiedWalletImage())", labels), 'sha256:' + 'a'.repeat(64));
  } finally { await rm(directory, { recursive: true, force: true }); }
});
