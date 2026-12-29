import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstat, mkdir, mkdtemp, realpath, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { assertOwnership, compose, docker, dockerBoundary, load, qualifiedWalletImage, withLock } from '../ops/local.mjs';
import { cleanup } from '../packages/mcp/dist/src/cleanup.js';
import { command, minimalEnvironment } from '../packages/mcp/dist/src/process.js';
import pkg from '../package.json' with { type: 'json' };

const name = 'credspan-local';
const api = 'http://127.0.0.1:8080';

export async function waitForWallet(url, run) {
  const status = await run('curl', ['--disable', '--noproxy', '*', '--fail', '--silent', '--output', '/dev/null',
    '--write-out', '%{http_code}', '--retry', '30', '--retry-all-errors', '--retry-delay', '1',
    '--retry-max-time', '30', '--max-time', '2', url + '/livez'], 35000);
  assert.match(status, /^2[0-9]{2}$/);
}

export function checkDoctor(output, version) {
  const lines = output.split(/\r?\n/);
  for (const line of [`Node: v${pkg.engines.node}`, `Docker: ${version}`,
    'Modified wallet peer: reviewed patch and OS package labels present',
    'Local API: management contract reachable']) assert.ok(lines.includes(line));
}

export function checkExample(output) {
  const result = JSON.parse(output.split('\n').at(-1));
  assert.ok(result.issued === true && result.acceptedBeforeRevocation === true &&
    result.acceptedAfterRevocation === false && result.historicalProofPreserved === true);
}

export function checkNames(containers, networks, volumes, control) {
  assert.ok(!containers.some(n => /^credspan-local[-_]/.test(n)));
  assert.ok(!networks.includes(name + '_default'));
  assert.ok(!volumes.some(v => v.startsWith(name + '_') || v === control));
}

function vacant(directory) {
  assertOwnership({ name, deploymentId: 'must-be-empty' });
  const hash = createHash('sha256').update(join(directory, 'project', 'control')).digest('hex');
  checkNames(docker(['ps', '-a', '--format', '{{.Names}}']).split('\n'),
    docker(['network', 'ls', '--format', '{{.Name}}']).split('\n'),
    docker(['volume', 'ls', '-q']).split('\n'), 'credspan_control_' + hash.slice(0, 16));
}

let stage = 'preflight';
async function tutorial() {
  process.umask(0o077);
  const root = process.cwd(), endpoint = dockerBoundary().prefix[1];
  const env = { ...minimalEnvironment(), HOME: process.env.HOME, DOCKER_HOST: endpoint, DOCKER_CONFIG: process.env.DOCKER_CONFIG };
  for (const key of Object.keys(process.env)) if (key.startsWith('COMPOSE_')) delete process.env[key];
  const stop = new AbortController();
  for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => stop.abort());
  const run = (binary, args, timeout = 30000) => command(binary, args, { env, timeout, signal: stop.signal });
  const git = (...args) => run('git', args);
  assert.equal(process.version, 'v' + pkg.engines.node);
  assert.equal(await run('pnpm', ['--version']), pkg.engines.pnpm);
  assert.equal(await git('status', '--porcelain'), '');
  const revision = await git('rev-parse', 'HEAD');
  const wallet = qualifiedWalletImage();
  const version = docker(['version', '--format', '{{.Server.Version}}']);
  const directory = await realpath(await mkdtemp(join(tmpdir(), 'credspan-tutorial-')));
  // Use the same private layout as the MCP fixture so its ownership checks apply.
  const state = join(directory, 'project');
  const local = (operation, signal = stop.signal) => command(process.execPath,
    ['ops/local.mjs', operation, state, ...(operation === 'check' ? [] : ['--apply'])],
    { env, timeout: 240000, signal });
  let initialized = false, retirementFailed = false;
  try {
    vacant(directory);
    const port = createServer();
    await new Promise((ok, fail) => port.once('error', fail).listen(8080, '127.0.0.1', ok));
    await new Promise(ok => port.close(ok));
    assert.ok(!docker(['image', 'ls', '-q', 'credspan-api:local']));
    stage = 'checkout';
    const source = join(directory, 'source');
    await mkdir(source);
    process.chdir(source);
    await git('init', '-q');
    await git('fetch', '--quiet', '--no-tags', '--depth=1', root, 'HEAD');
    await git('checkout', '--quiet', '--detach', 'FETCH_HEAD');
    assert.equal(await git('rev-parse', 'HEAD'), revision);
    assert.equal(await git('status', '--porcelain'), '');
    for (const file of ['apps/api/package.json', 'apps/console/public/site.webmanifest']) {
      assert.equal((await lstat(file)).mode & 0o777, 0o600);
    }
    stage = 'install';
    await run('pnpm', ['install', '--frozen-lockfile'], 300000);
    stage = 'build';
    assert.ok(!docker(['image', 'ls', '-q', 'credspan-api:local']));
    const build = JSON.parse((await run(process.execPath, ['ops/build.mjs'], 1300000)).split('\n').at(-1));
    assert.ok(build.source === revision && build.interim === false);
    stage = 'init';
    vacant(directory);
    stop.signal.throwIfAborted();
    const init = await local('init');
    initialized = true;
    assert.ok(JSON.parse(init).initialized === true);
    const project = await load(state);
    assert.ok(project.name === name && project.port === 8080 && project.walletImage === wallet && project.image === build.image);
    assert.equal((await lstat(join(state, 'secrets/management_key'))).mode & 0o777, 0o600);
    stage = 'check';
    assert.ok(JSON.parse(await local('check')).valid === true);
    stage = 'provision';
    await local('provision');
    stage = 'up';
    await local('up');
    stage = 'wallet';
    const address = await withLock(project, 'start', async () => {
      compose(project, ['--profile', 'holder', 'up', '-d', '--wait', 'wallet']);
      return compose(project, ['--profile', 'holder', 'port', 'wallet', '7006']);
    });
    assert.match(address, /^127\.0\.0\.1:[0-9]+$/);
    Object.assign(env, { CREDSPAN_API_URL: api, CREDSPAN_WALLET_URL: 'http://' + address,
      CREDSPAN_HOSTED_SANDBOX: '0', MANAGEMENT_API_KEY_FILE: join(state, 'secrets/management_key') });
    await waitForWallet(env.CREDSPAN_WALLET_URL, run);
    stage = 'console';
    const asset = await fetch(api + '/console/site.webmanifest', { redirect: 'error', signal: AbortSignal.timeout(5000) });
    assert.ok(asset.status === 200 && (await asset.json()).name === 'Credspan');
    stage = 'doctor';
    checkDoctor(await run('pnpm', ['run', 'doctor']), version);
    stage = 'example';
    checkExample(await run('pnpm', ['example'], 90000));
    stage = 'down';
  } catch (error) {
    retirementFailed = error.code === 'cleanup_required';
    throw error;
  } finally {
    const failedAt = stage;
    stage = 'cleanup';
    assert.ok(!retirementFailed);
    // Init records ownership before creating any volume, even on partial failure.
    const marker = await lstat(join(state, 'project.json')).catch(error => { if (error.code !== 'ENOENT') throw error; });
    let downFailed = false;
    if (marker) {
      const project = await load(state);
      assert.equal(project.name, name);
      if (initialized) {
        try {
          assert.equal(await local('down', null), 'Local services stopped; volumes retained.');
          assert.ok(!docker(['ps', '-aq', '--filter', 'label=com.docker.compose.project=' + name]));
          if (failedAt === 'down') {
            const retained = docker(['volume', 'ls', '-q']).split('\n');
            for (const volume of [project.controlVolume, project.runtimeVolume, project.maintenanceVolume, name + '_postgres', name + '_wallet']) {
              assert.ok(retained.includes(volume));
            }
          }
        } catch (error) {
          if (error.code === 'cleanup_required') throw error;
          downFailed = true;
        }
      }
      const result = await cleanup({ endpoint }, { directory, id: project.deploymentId, name }, env);
      assert.ok(result.complete);
      vacant(directory);
    }
    process.chdir(root);
    await rm(directory, { recursive: true });
    assert.ok(marker || !initialized);
    stage = 'down';
    assert.ok(!downFailed);
    stage = failedAt;
  }
  stop.signal.throwIfAborted();
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    await tutorial();
    console.log('Tutorial passed with a private checkout, real wallet, revocation and verified cleanup.');
  } catch {
    console.error(`Tutorial failed at ${stage}.`);
    process.exitCode = 1;
  }
}
