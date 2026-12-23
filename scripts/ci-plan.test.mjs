import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rename, rm } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { peerInputs } from '../vendor/waltid/build-peer.mjs';
import { docsOnly, classify, checkResults } from './ci-plan.mjs';

test('only explicit documents qualify; all runtime, build, test and unknown paths fail closed', () => {
  assert.equal(docsOnly(['README.md', 'docs/hosted-sandbox.md', 'docs/nested/guide.md']), true);
  for (const path of ['package.json', 'pnpm-lock.yaml', '.github/workflows/ci.yml', 'vendor/waltid/build-peer.mjs', 'ops/build.mjs', 'packages/api/test.md', 'docs/example.mjs', 'docs/assets/logo.png', 'unknown.md', 'README.md\npackage.json']) assert.equal(docsOnly(['README.md', path]), false, path);
  assert.equal(docsOnly([]), false);
});

test('PR aggregate diff checks both sides of renames and defaults full on incomplete evidence', () => {
  const input = { event: 'pull_request', base: 'a'.repeat(40), head: 'b'.repeat(40) };
  assert.equal(classify(input, args => { assert.deepEqual(args, ['diff', '--name-only', '--no-renames', '-z', `${input.base}...${input.head}`, '--']); return 'docs/guide.md\0'; }), true);
  for (const output of ['', 'README.md', 'README.md\0packages/api/main.ts\0']) assert.equal(classify(input, () => output), false);
  assert.equal(classify(input, () => { throw Error('shallow/missing base'); }), false);
  assert.equal(classify({ ...input, base: '' }), false);
  assert.equal(classify({ ...input, event: 'push' }, () => { throw Error('must not run'); }), false);
});

test('real aggregate Git diff retains earlier runtime edits and the runtime side of a rename', async () => {
  const cwd = await mkdtemp(join(tmpdir(), 'credspan-ci-plan-'));
  const git = args => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  const commit = () => { git(['add', '.']); git(['commit', '-m', 'synthetic fixture']); return git(['rev-parse', 'HEAD']).trim(); };
  try {
    git(['init']); git(['config', 'user.name', 'CI fixture']); git(['config', 'user.email', 'fixture@example.invalid']);
    await mkdir(join(cwd, 'runtime')); await mkdir(join(cwd, 'docs'));
    await writeFile(join(cwd, 'runtime/code.mjs'), 'export const value = 1;');
    const base = commit();
    await writeFile(join(cwd, 'docs/guide.md'), 'Documentation');
    const docsHead = commit();
    assert.equal(classify({ event: 'pull_request', base, head: docsHead }, git), true);
    await rename(join(cwd, 'runtime/code.mjs'), join(cwd, 'docs/code.md'));
    const renamedHead = commit();
    assert.equal(classify({ event: 'pull_request', base, head: renamedHead }, git), false);
    await writeFile(join(cwd, 'docs/guide.md'), 'Later documentation edit');
    assert.equal(classify({ event: 'pull_request', base, head: commit() }, git), false);
  } finally { await rm(cwd, { recursive: true, force: true }); }
});

test('workflow keeps full coverage and an always-evaluated gate; only main can save peer caches', () => {
  const text = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  assert.doesNotMatch(text, /paths(?:-ignore)?:|continue-on-error:|restore-keys:|uses: actions\/cache@/);
  assert.match(text, /runner: \[ubuntu-24\.04, ubuntu-24\.04-arm\]/);
  assert.match(text, /ref: 84f16d82ef3851d78a5f7dcd789280601e088789/);
  assert.match(text, /needs: \[changes, security, codeql, native, integration, mcp\]\n    if: always\(\)/);
  assert.match(text, /cancel-in-progress: \$\{\{ github.event_name == 'pull_request' \}\}/);
  assert.equal([...text.matchAll(/uses: actions\/cache\/save@/g)].length, 2);
  assert.equal([...text.matchAll(/- if: github.event_name == 'push' && github.ref == 'refs\/heads\/main' && steps.peer-cache.outputs.cache-hit != 'true'\n        uses: actions\/cache\/save@/g)].length, 2);
});

test('source scans stay read-only and image findings block before cache save', () => {
  const text = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  assert.doesNotMatch(text, /: write|write-all|upload-artifact|ignore-unfixed|ignore-registry-errors/);
  assert.equal(text.match(/uses: actions\/checkout@/g).length, text.match(/persist-credentials: false/g).length);
  assert.match(text, /language: \[javascript-typescript, actions\]/);
  assert.match(text, /upload: never\n          upload-database: false/);
  assert.match(text, /\.results == \[\]/);
  assert.match(text, /gitleaks dir --redact=100 --ignore-gitleaks-allow .* >\/dev\/null 2>&1/);
  assert.match(text, /pnpm@12\.18\.0 audit --audit-level high >\/dev\/null 2>&1/);
  assert.match(text, /test:operations[\s\S]*?node ops\/tools\.mjs trivy[\s\S]*?image --image-src docker --scanners vuln --severity HIGH,CRITICAL --exit-code 1[\s\S]*?credspan-api:local >\/dev\/null 2>&1[\s\S]*?actions\/cache\/save@/);
});

test('weekly updates cover the workspace, workflows and coordinated Docker pins', async () => {
  const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
  const updates = read('.github/dependabot.yml').split('  - package-ecosystem: ').slice(1);
  assert.deepEqual(updates.map(entry => entry.split('\n')[0]), ['npm', 'github-actions', 'docker']);
  for (const entry of updates) assert.match(entry, /interval: weekly/);
  assert.match(updates[2], /directories: \["\/", "\/ops\/hosted"\]/);
  const from = path => [...read(path).matchAll(/^FROM (?:--platform=\S+ )?(\S+)/gm)].map(match => match[1]);
  const { node, runtime } = JSON.parse(read('ops/images.json'));
  for (const path of ['Dockerfile', 'ops/hosted/Dockerfile']) assert.deepEqual(from(path), [node, runtime]);
  const { jdk, base } = await peerInputs();
  const [source, ...wallet] = from('ops/hosted/Wallet.Dockerfile');
  assert.match(source, /^node:[\d.]+-trixie@sha256:[a-f0-9]{64}$/);
  assert.equal(source.split('-')[0], 'node:' + read('.node-version').trim());
  assert.deepEqual(wallet, [jdk, base]);
});

test('required gate permits only expected fast/full results, never failures or accidental skips', () => {
  const needs = docs => ({ security: { result: 'success' }, codeql: { result: 'success' }, changes: { result: 'success', outputs: { docs } }, ...Object.fromEntries(['native', 'integration', 'mcp'].map(job => [job, { result: docs === 'true' ? 'skipped' : 'success' }])) });
  for (const docs of ['true', 'false']) {
    checkResults(needs(docs));
    for (const job of ['changes', 'security', 'codeql', 'native', 'integration', 'mcp']) for (const result of [undefined, 'failure', 'cancelled', 'skipped', 'success']) {
      const bad = needs(docs);
      if (bad[job].result === result) continue;
      if (result === undefined) delete bad[job];
      else bad[job].result = result;
      assert.throws(() => checkResults(bad));
    }
  }
  for (const docs of ['', 'yes', undefined]) assert.throws(() => checkResults(needs(docs)));
  assert.throws(() => checkResults({}));
});
