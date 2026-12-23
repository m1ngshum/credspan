import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { approvalText, checkCandidate, checkRelease, checkScan } from './check-release.mjs';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { checkActionPins, checkReleaseWorkflow, checkEnv, checkWorkflow, checkPngHeader, checkOperatorMetadata } from './check-foundation.mjs';

test('privacy checks reject common operator metadata without recording actual values', () => {
  for (const text of ['operator@' + 'gmail.com', 'https://' + 'a'.repeat(20) + '.supabase.co', 'credspan_owner.' + 'a'.repeat(20), 'zone_id: `' + 'a'.repeat(32) + '`', '--site ' + 'a'.repeat(8) + ('-' + 'a'.repeat(4)).repeat(3) + '-' + 'a'.repeat(12)]) assert.throws(() => checkOperatorMetadata(text));
  checkOperatorMetadata('operator@example.invalid https://<project-ref>.supabase.co --site "$NETLIFY_SITE_ID" keyless@distroless.iam.gserviceaccount.com');
});

test('secret failure reports the filename without printing the matched file', () => {
  const marker = 'synthetic-file-content';
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import { readFileSync } from 'node:fs';
    import { checkSecret } from './scripts/check-foundation.mjs';
    checkSecret('fixture.txt', readFileSync(0, 'utf8'));
  `], { encoding: 'utf8', input: marker + '\n-----BEGIN ' + 'PRIVATE KEY-----' });
  assert.equal(result.status, 1);
  assert.ok(result.stderr.includes('Possible secret: fixture.txt'));
  assert.ok(!result.stderr.includes(marker));
});

test('sample environment permits only comments, empty values, and placeholders', () => {
  checkEnv('# comment\nAPI_KEY=<sandbox-key>\nURL=\n');
  assert.throws(() => checkEnv('API_KEY=real-looking-value'));
  assert.throws(() => checkEnv('export API_KEY=<key>'));
});

test('brand PNG header checks dimensions and alpha channel type', () => {
  const logo = readFileSync(new URL('../docs/assets/brand/logo.png', import.meta.url));
  checkPngHeader(logo, 1254, 1254, 6);
  assert.throws(() => checkPngHeader(logo, 1024, 1024, 6));
  assert.throws(() => checkPngHeader(logo, 1254, 1254, 2));
  assert.throws(() => checkPngHeader(logo.subarray(0, 8), 1254, 1254, 6));
});

test('CI rejects mutable actions, elevated events, and secret references', () => {
  const valid = `permissions:\n  contents: read\nname: ci\nuses: actions/checkout@${'a'.repeat(40)}\n`;
  checkWorkflow(valid);
  assert.throws(() => checkWorkflow(valid.replace('a'.repeat(40), 'v4')));
  assert.throws(() => checkWorkflow(valid + 'pull_request_target:'));
  assert.throws(() => checkWorkflow(valid + '${{ secrets.TOKEN }}'));
});

test('release stays manual, owner-approved and limited to source attestations', () => {
  const text = readFileSync(new URL('../.github/workflows/release-artifacts.yml', import.meta.url), 'utf8');
  checkReleaseWorkflow(text);
  for (const [before, after] of [
    ['workflow_dispatch:', 'push:\n  workflow_dispatch:'], ['default: false', 'default: true'],
    ['m1ngshum/credspan', 'fork/repo'], ["'public'", "'private'"], ['refs/heads/main', 'refs/heads/other'],
    ['github.ref_protected', 'true'], ['github.actor == github.repository_owner', 'true'],
    ['needs: qualify', 'needs: []'], ['&& inputs.attest', ''], ['if: inputs.attest', 'if: false'],
    ['contents: read', 'contents: write'], ['actions: read', 'actions: read\n      id-token: write'],
    ['persist-credentials: false', 'persist-credentials: true'], ['steps:', 'environment: unprotected\n    steps:'],
    ['ops/build.mjs', 'other.mjs'], ['check-release.mjs image', 'check-release.mjs prepare'],
    ['check-release.mjs approve', 'check-release.mjs prepare'], ['check-release.mjs recheck', 'true'],
    ['credspan-${{ env.VERSION }}.tar.gz', 'image.tar'], ['source.spdx.json', 'vulnerabilities.json'],
    ['- run: node scripts/check-release.mjs approve', '- if: false\n        run: node scripts/check-release.mjs approve'],
    ['actions/attest@', 'actions/upload-artifact@'], ['create-storage-record: false', 'push-to-registry: true'],
    ['github.token', 'secrets.KEY'], ['actions/checkout@', 'actions/checkout@main #'],
  ]) assert.throws(() => checkReleaseWorkflow(text.replace(before, after)), before);
});

test('release rechecks public protected main, latest push CI, unused tag and exact owner approval', async () => {
  const sha = 'a'.repeat(40), other = 'b'.repeat(40);
  const env = {
    GITHUB_REPOSITORY: 'm1ngshum/credspan', GITHUB_REF_PROTECTED: 'true', GITHUB_REF: 'refs/heads/main',
    GITHUB_ACTOR: 'm1ngshum', GITHUB_TRIGGERING_ACTOR: 'm1ngshum', GITHUB_EVENT_NAME: 'workflow_dispatch',
    GITHUB_RUN_ATTEMPT: '1', GITHUB_TOKEN: 'fixture', GITHUB_SHA: sha, COMMIT: sha, VERSION: 'v0.1.0-preview.1', APPROVAL: '123',
  };
  const run = { id: 1, head_sha: sha, head_branch: 'main', event: 'push', status: 'completed', conclusion: 'success' };
  const comment = { user: { login: 'm1ngshum' }, commit_id: sha, body: 'exact approval' };
  const data = {
    '': { visibility: 'public' }, '/branches/main': { protected: true, commit: { sha } },
    '/git/matching-refs/tags/v0.1.0-preview.1': [], '/comments/123': comment,
    [`/actions/workflows/ci.yml/runs?branch=main&event=push&head_sha=${sha}&per_page=100`]: { workflow_runs: [run] },
    '/actions/runs/1/jobs?filter=latest&per_page=100': { jobs: [{ name: 'ci', status: 'completed', conclusion: 'success' }] },
  };
  const check = (patch = {}, changes = {}, status = 200) => checkRelease({ ...env, ...patch }, comment.body, async (url, options) => {
    assert.equal(options.redirect, 'error');
    const path = url.replace('https://api.github.com/repos/m1ngshum/credspan', '');
    assert.ok(Object.hasOwn(data, path));
    return { ok: true, status: path.startsWith('/git/') ? status : 200, json: () => changes[path] ?? data[path] };
  });
  await check();
  for (const patch of [{ GITHUB_ACTOR: 'other' }, { GITHUB_TRIGGERING_ACTOR: 'other' }, { GITHUB_RUN_ATTEMPT: '2' },
    { GITHUB_REPOSITORY: 'fork/credspan' }, { GITHUB_REF: 'refs/heads/topic' }, { GITHUB_REF_PROTECTED: 'false' },
    { GITHUB_EVENT_NAME: 'push' }, { APPROVAL: '' }, { APPROVAL: '../123' }]) await assert.rejects(check(patch));
  for (const status of [403, 404, 500]) await assert.rejects(check({}, {}, status));
  for (const patch of [{ user: { login: 'other' } }, { commit_id: other }, { body: 'changed' }])
    await assert.rejects(check({}, { '/comments/123': { ...comment, ...patch } }));
  const runs = Object.keys(data).find(key => key.includes('/workflows/'));
  for (const changes of [
    { '': { visibility: 'private' } }, { '/branches/main': { protected: true, commit: { sha: other } } },
    { '/branches/main': { protected: false, commit: { sha } } }, { '/git/matching-refs/tags/v0.1.0-preview.1': [{}] },
    { '/git/matching-refs/tags/v0.1.0-preview.1': {} }, { [runs]: { workflow_runs: [] } },
    { [runs]: { workflow_runs: [run, { ...run, id: 2, conclusion: 'failure' }] } },
    { '/actions/runs/1/jobs?filter=latest&per_page=100': { jobs: [] } },
  ]) await assert.rejects(check({}, changes));
});

test('release rejects changed archive, manifest, inventory or notes and malformed previews', () => {
  const directory = mkdtempSync(join(tmpdir(), 'release-test-'));
  const hash = value => createHash('sha256').update(value).digest('hex');
  const env = { COMMIT: 'a'.repeat(40), GITHUB_SHA: 'a'.repeat(40), VERSION: 'v0.1.0-preview.1', ARCHIVE: hash('archive'), MANIFEST: hash('manifest'), NOTES: hash('notes') };
  try {
    writeFileSync(join(directory, 'credspan-v0.1.0-preview.1.tar.gz'), 'archive');
    writeFileSync(join(directory, 'source-preview.json'), 'manifest');
    checkCandidate(env, directory);
    for (const patch of [{ COMMIT: 'b'.repeat(40) }, { ARCHIVE: hash('changed') }, { MANIFEST: hash('changed') }, { NOTES: '' }])
      assert.throws(() => checkCandidate({ ...env, ...patch }, directory));
    for (const VERSION of ['v0.01.1-preview.1', 'v0.1.0-preview.0', 'v1.1.0-preview.1', 'v0.1.0-preview.1\nextra'])
      assert.throws(() => checkCandidate({ ...env, VERSION }, directory), /Invalid source/);
    const sbom = { SPDXID: 'SPDXRef-DOCUMENT', spdxVersion: 'SPDX-2.3', documentNamespace: 'https://anchore.com/syft/dir/credspan-' + 'a'.repeat(36), creationInfo: { created: '2026-01-01T00:00:00Z' }, packages: [{}] };
    const approved = approvalText(env, JSON.stringify(sbom));
    assert.notEqual(approvalText({ ...env, NOTES: hash('other') }, JSON.stringify(sbom)), approved);
    assert.notEqual(approvalText(env, JSON.stringify({ ...sbom, packages: [{ name: 'changed' }] })), approved);
    assert.throws(() => approvalText(env, '{}'));
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('release requires dated OS and Node package scans without blocking findings', () => {
  const report = { CreatedAt: new Date().toISOString(), Results: [{ Class: 'os-pkgs' }, { Class: 'lang-pkgs', Type: 'node-pkg' }] };
  checkScan(report);
  assert.throws(() => checkScan(report, Date.now() + 3600000));
  assert.throws(() => checkScan({ ...report, Results: [] }));
  assert.throws(() => checkScan({ ...report, Results: [report.Results[1]] }));
  assert.throws(() => checkScan({ ...report, Results: [report.Results[0], { Class: 'lang-pkgs', Type: 'jar' }] }));
  report.Results[1].Vulnerabilities = [{ Severity: 'LOW' }, { Severity: 'MEDIUM' }];
  checkScan(report);
  for (const Severity of ['HIGH', 'CRITICAL', 'UNKNOWN', undefined]) {
    report.Results[1].Vulnerabilities = [{ Severity }];
    assert.throws(() => checkScan(report));
  }
});

test('source preview uses immutable actions', () => {
  const workflow = readFileSync(new URL('../.github/workflows/source-preview.yml', import.meta.url), 'utf8');
  checkActionPins(workflow);
  assert.throws(() => checkActionPins(workflow.replace(/actions\/checkout@[a-f0-9]{40}/, 'actions/checkout@main')));
});
