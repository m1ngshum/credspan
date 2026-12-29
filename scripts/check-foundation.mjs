import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export function checkEnv(text) {
  for (const line of text.split('\n')) {
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    assert.match(line, /^[A-Z][A-Z0-9_]*=(?:|<[^>]+>)$/, 'Sample environment values must be empty or explicit <placeholders>');
  }
}

export function checkOperatorMetadata(text) {
  assert.doesNotMatch(text, /\b[A-Z0-9._%+-]+@(?:gmail|googlemail|outlook|hotmail|icloud|yahoo)\.com\b/i, 'Use a placeholder instead of an operator email');
  assert.doesNotMatch(text, /\b[a-z0-9]{20}\.supabase\.co\b|\bcredspan_owner\.[a-z0-9]{20}\b/i, 'Keep actual Supabase project references private');
  assert.doesNotMatch(text, /(?:--site\s+|(?:project|site|team|zone|rule|entrypoint|deployment)[ _-]?id\s*[:=]\s*`?)(?:[a-f0-9]{32}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\b/i, 'Keep actual provider identifiers private');
}

export function checkSecret(file, text) {
  if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:ghp_|github_pat_)[A-Za-z0-9_]{20,}|\bAKIA[A-Z0-9]{16}\b/.test(text)) assert.fail(`Possible secret: ${file}`);
}

export function checkActionPins(text) {
  for (const match of text.matchAll(/uses:\s*(\S+)/g)) {
    assert.match(match[1], /^[\w.-]+\/[\w./-]+@[a-f0-9]{40}$/, 'Pin workflow actions to full commit SHAs');
  }
}

export function checkWorkflow(text) {
  assert.match(text, /permissions:\n  contents: read\n/);
  assert.match(text, /name: ci\n/);
  assert.doesNotMatch(text, /pull_request_target|secrets\.|write-all|contents: write/);
  checkActionPins(text);
}

export function checkReleaseWorkflow(text) {
  checkActionPins(text);
  assert.match(text, /\non:\n  workflow_dispatch:\n/);
  assert.match(text, /\n      attest:\n        description: [^\n]+\n        type: boolean\n        default: false\npermissions: \{\}\nconcurrency:\n  group: credspan-source-attestation\n  cancel-in-progress: false\n/);
  assert.doesNotMatch(text, /secrets\b|environment:|continue-on-error|write-all|push-to-registry|docker push|gh release|git push/i);
  const [header, jobs] = text.split('\njobs:\n');
  assert.deepEqual(header.split('permissions:')[0].match(/^  \S.*$/gm), ['  workflow_dispatch:']);
  assert.deepEqual(jobs.match(/^  [\w-]+:/gm), ['  qualify:', '  attest:']);
  const [qualify, attest] = jobs.split('\n  attest:\n');
  const guard = "github.repository == 'm1ngshum/credspan' && github.event.repository.visibility == 'public' && github.ref == 'refs/heads/main' && github.ref_protected && github.actor == github.repository_owner && github.triggering_actor == github.repository_owner && github.run_attempt == 1";
  assert.ok(qualify.startsWith(`  qualify:\n    if: ${guard}\n`));
  assert.ok(attest.startsWith(`    needs: qualify\n    if: ${guard} && inputs.attest && inputs.approval != ''\n`));
  for (const job of [qualify, attest]) {
    assert.match(job, /    runs-on: ubuntu-24\.04\n    timeout-minutes: \d+\n    permissions:\n      contents: read\n      actions: read\n/);
    assert.match(job, /actions\/checkout@[a-f0-9]{40}[^\n]*\n        with:\n          persist-credentials: false\n/);
    assert.match(job, /package-manager-cache: false\n/);
  }
  assert.deepEqual(text.match(/^ +(?:- )?if:.*$/gm)?.filter(line => !line.startsWith('    if: ')), ['      - if: inputs.attest']);
  assert.doesNotMatch(qualify, /\bwrite\b/);
  assert.deepEqual(text.match(/^.*\bwrite\b.*$/gm), ['      id-token: write', '      attestations: write']);
  assert.deepEqual([...text.matchAll(/uses: (\S+)@/g)].map(m => m[1]), ['actions/checkout', 'actions/setup-node', 'actions/checkout', 'actions/setup-node', 'actions/attest', 'actions/attest']);
  const commands = job => [...job.matchAll(/run: (.*)/g)].map(m => m[1]);
  const check = mode => 'node scripts/check-release.mjs ' + mode;
  assert.deepEqual(commands(qualify), [check('prepare'), check('inventory'), check('recheck'), 'node ops/build.mjs', check('image')]);
  assert.match(qualify, /- if: inputs\.attest\n        run: node scripts\/check-release\.mjs recheck/);
  assert.deepEqual(commands(attest), [check('approve'), check('recheck')]);
  const steps = attest.split('uses: actions/attest@');
  assert.ok(steps[0].includes(check('approve')) && steps[1].includes(check('recheck')));
  for (const step of steps.slice(1)) {
    assert.ok(step.includes('subject-path: ${{ runner.temp }}/preview/credspan-${{ env.VERSION }}.tar.gz\n'));
    assert.ok(step.includes('create-storage-record: false\n'));
  }
  assert.doesNotMatch(attest, /predicate(?:-type|-path)?:|subject-(?:digest|name|checksums):/);
  assert.doesNotMatch(steps[1], /sbom-path:/);
  assert.ok(steps[2].includes('sbom-path: ${{ runner.temp }}/source.spdx.json\n'));
}

export function checkPngHeader(data, width, height, colorType) {
  assert.equal(data.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', 'Invalid PNG signature');
  assert.equal(data.readUInt32BE(8), 13, 'Invalid IHDR length');
  assert.equal(data.subarray(12, 16).toString(), 'IHDR');
  assert.equal(data.readUInt32BE(16), width);
  assert.equal(data.readUInt32BE(20), height);
  assert.equal(data[24], 8, 'Expected 8-bit channels');
  assert.equal(data[25], colorType, 'Unexpected color/alpha channel type');
}

export function checkFoundation() {
  const tracked = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' }).split('\0').filter(Boolean);
  const read = (file) => readFileSync(file, 'utf8');
  for (const file of ['README.md', 'LICENSE', 'AGENTS.md', 'CONTRIBUTING.md', 'SECURITY.md', 'ROADMAP.md', 'docs/threat-model.md', 'docs/dependency-plan.md', 'pnpm-workspace.yaml', 'pnpm-lock.yaml', '.github/dependabot.yml', '.env.example']) assert.ok(tracked.includes(file), `Required tracked file: ${file}`);
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(pkg.packageManager, 'pnpm@12.18.0');
  assert.equal(pkg.engines.node, read('.node-version').trim());
  assert.equal(pkg.engines.pnpm, '12.18.0');
  assert.ok(!pkg.dependencies, 'Runtime dependencies belong to their consuming workspace');
  assert.match(read('LICENSE'), /Apache License\s+Version 2\.0, January 2004/);
  checkEnv(read('.env.example'));
  checkWorkflow(read('.github/workflows/ci.yml'));
  checkReleaseWorkflow(read('.github/workflows/release-artifacts.yml'));
  for (const file of tracked) {
    if (/^\.github\/workflows\/[^/]+\.ya?ml$/.test(file)) checkActionPins(read(file));
    assert.ok(!/(^|\/)\.env(?:\.|$)/.test(file) || file === '.env.example', `Forbidden environment file: ${file}`);
    assert.ok(!/\.(?:pem|key|p12|pfx)$/i.test(file), `Forbidden key material: ${file}`);
    if (!/\.(?:png|jpg|jpeg|gif|ico)$/i.test(file)) {
      const text = read(file);
      try { checkOperatorMetadata(text); } catch { assert.fail(`Possible private operator metadata: ${file}; inspect privately without logging the value`); }
      checkSecret(file, text);
      if (file.endsWith('.md')) for (const match of text.matchAll(/\]\(([^)]+)\)/g)) {
        const target = match[1];
        if (/^(?:https?:|#)/.test(target)) continue;
        assert.ok(tracked.includes(resolve(dirname(file), target.split('#')[0]).slice(process.cwd().length + 1)), `Untracked or broken link in ${file}: ${target}`);
      }
    }
  }
  for (const [file, width, height, colorType] of [
    ['docs/assets/brand/logo.png', 1254, 1254, 6],
    ['docs/assets/brand/banner.png', 1774, 887, 2],
  ]) {
    assert.ok(tracked.includes(file), `Missing tracked branding: ${file}`);
    checkPngHeader(readFileSync(file), width, height, colorType);
  }
  console.log('Foundation contracts passed (not a comprehensive secret scan or product test).');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) checkFoundation();
