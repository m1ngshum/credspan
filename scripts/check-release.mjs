import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { gzipSync, gunzipSync } from 'node:zlib';
import { requireReleaseCi } from '../ops/release-gate.mjs';
import { verifyManifest } from '../ops/manifest.mjs';

const repository = 'm1ngshum/credspan';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function checkInputs(env) {
  const { VERSION, COMMIT, ARCHIVE, MANIFEST, NOTES } = env;
  if (!/^v0\.(0|[1-9]\d*)\.(0|[1-9]\d*)-preview\.[1-9]\d*$/.test(VERSION) || VERSION.length > 100 ||
      !/^[a-f0-9]{40}$/.test(COMMIT) || COMMIT !== env.GITHUB_SHA ||
      ![ARCHIVE, MANIFEST, NOTES].every(value => /^[a-f0-9]{64}$/.test(value))) throw Error('Invalid source preview inputs');
}

export function checkCandidate(env, directory) {
  checkInputs(env);
  const { VERSION, ARCHIVE, MANIFEST } = env;
  const archive = join(directory, `credspan-${VERSION}.tar.gz`);
  if (digest(readFileSync(archive)) !== ARCHIVE || digest(readFileSync(join(directory, 'source-preview.json'))) !== MANIFEST)
    throw Error('Candidate differs from reviewed bytes');
  return archive;
}

export function approvalText(env, bytes) {
  const sbom = JSON.parse(bytes);
  if (sbom.spdxVersion !== 'SPDX-2.3' || sbom.SPDXID !== 'SPDXRef-DOCUMENT' || !Array.isArray(sbom.packages) || !sbom.packages.length ||
      !/^https:\/\/anchore\.com\/syft\/dir\/credspan-[a-f0-9-]{36}$/.test(sbom.documentNamespace) ||
      !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(sbom.creationInfo?.created)) throw Error('Invalid source inventory');
  // Syft generates a new timestamp and document UUID on each scan.
  delete sbom.documentNamespace;
  delete sbom.creationInfo.created;
  return ['Approve public source attestations only', repository, env.VERSION, env.COMMIT,
    env.ARCHIVE, env.MANIFEST, env.NOTES, digest(JSON.stringify(sbom))].join(' ');
}

export async function checkRelease(env, approval, request = fetch) {
  if (env.GITHUB_REPOSITORY !== repository || env.GITHUB_REF_PROTECTED !== 'true' ||
      env.GITHUB_EVENT_NAME !== 'workflow_dispatch' || env.GITHUB_RUN_ATTEMPT !== '1' ||
      env.GITHUB_ACTOR !== 'm1ngshum' || env.GITHUB_TRIGGERING_ACTOR !== 'm1ngshum') throw Error('Owner dispatch on protected main required');
  await requireReleaseCi(env, request);
  const api = async path => {
    const response = await request(`https://api.github.com/repos/${repository}${path ? '/' + path : ''}`, {
      headers: { authorization: `Bearer ${env.GITHUB_TOKEN}` }, redirect: 'error', signal: AbortSignal.timeout(15000),
    });
    if (response.status !== 200) throw Error('Cannot verify release state');
    return response.json();
  };
  if ((await api('')).visibility !== 'public') throw Error('Public repository required');
  if (approval) {
    if (!/^[1-9]\d*$/.test(env.APPROVAL)) throw Error('Missing approval comment');
    const comment = await api('comments/' + env.APPROVAL);
    if (comment.user?.login !== 'm1ngshum' || comment.commit_id !== env.COMMIT || comment.body !== approval)
      throw Error('Missing exact owner approval');
  }
  const tags = await api('git/matching-refs/tags/' + env.VERSION);
  if (!Array.isArray(tags) || tags.length) throw Error('Preview tag or matching prefix in use');
  const main = await api('branches/main');
  if (main.protected !== true || main.commit?.sha !== env.COMMIT) throw Error('Protected main changed');
}

export function checkScan(report, now = Date.now()) {
  const age = now - Date.parse(report.CreatedAt);
  if (!(age >= 0 && age < 3600000) || !Array.isArray(report.Results) || !report.Results.some(result => result.Class === 'os-pkgs') ||
      !report.Results.some(result => result.Class === 'lang-pkgs' && result.Type === 'node-pkg') ||
      !report.Results.every(result => (result.Vulnerabilities ?? []).every(v => ['LOW', 'MEDIUM'].includes(v.Severity))))
    throw Error('Missing, stale or blocking Trivy results. Review findings privately.');
}

async function run(mode, env) {
  checkInputs(env);
  const directory = join(env.RUNNER_TEMP, 'preview');
  const inventory = join(env.RUNNER_TEMP, 'source.spdx.json');
  if (mode === 'image') {
    const { artifacts } = await import('../ops/artifacts.mjs');
    const { docker } = await import('../ops/local.mjs');
    const evidence = join(env.RUNNER_TEMP, 'image-evidence');
    const { manifestPath } = await artifacts(evidence);
    const { image, createdAt, vulnerabilityCounts } = await verifyManifest(evidence, manifestPath, env.GITHUB_SHA);
    docker(['run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL', image, 'node', '--input-type=module',
      '-e', "import { createApplication } from './dist/src/app.js'; if (process.getuid() === 0 || typeof createApplication !== 'function') process.exit(1)"]);
    console.log('Trivy scan completed', createdAt, vulnerabilityCounts);
    checkScan(JSON.parse(readFileSync(join(evidence, 'vulnerabilities.json'))));
    return;
  }
  if (mode === 'prepare' || mode === 'approve')
    execFileSync(process.execPath, ['ops/source-preview.mjs', env.VERSION, env.GITHUB_SHA, directory], { stdio: 'pipe' });
  const archive = checkCandidate(env, directory);
  if (mode === 'prepare') return checkRelease(env);
  if (mode === 'inventory') {
    const { tool } = await import('../ops/tools.mjs');
    const source = join(env.RUNNER_TEMP, 'source');
    mkdirSync(source);
    execFileSync('tar', ['-xzf', archive, '--strip-components=1', '-C', source]);
    const bytes = execFileSync(await tool('syft'), ['dir:' + source, '--source-name', 'credspan', '--source-version', env.VERSION, '-o', 'spdx-json', '-q'],
      { env: { ...env, SYFT_CHECK_FOR_APP_UPDATE: 'false' }, maxBuffer: 4 * 1024 * 1024 });
    const encoded = gzipSync(bytes).toString('base64url');
    if (encoded.length > 120000) throw Error('Source inventory exceeds job environment limit');
    writeFileSync(inventory, bytes, { flag: 'wx' });
    console.log(approvalText(env, bytes));
    appendFileSync(env.GITHUB_OUTPUT, `sbom=${encoded}\n`);
    return;
  }
  if (mode === 'approve')
    writeFileSync(inventory, gunzipSync(Buffer.from(env.INVENTORY, 'base64url'), { maxOutputLength: 4 * 1024 * 1024 }), { flag: 'wx' });
  else if (mode !== 'recheck') throw Error('Unknown release check');
  await checkRelease(env, approvalText(env, readFileSync(inventory)));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { await run(process.argv[2], process.env); }
  catch {
    console.error('Release check failed. Inspect the candidate and gates privately.');
    process.exitCode = 1;
  }
}
