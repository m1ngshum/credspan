import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const documents = new Set(['README.md', 'AGENTS.md', 'CONTRIBUTING.md', 'ROADMAP.md', 'SECURITY.md', 'LICENSE']);
export function docsOnly(paths) {
  return paths.length > 0 && paths.every(path => documents.has(path) || /^docs\/(?:[\w-]+\/)*[\w.-]+\.md$/.test(path));
}

export function classify({ event, base, head }, git = args => execFileSync('git', args, { encoding: 'utf8' })) {
  if (event !== 'pull_request' || !/^[a-f0-9]{40}$/.test(base ?? '') || !/^[a-f0-9]{40}$/.test(head ?? '')) return false;
  try {
    const changes = git(['diff', '--name-only', '--no-renames', '-z', `${base}...${head}`, '--']);
    if (!changes.endsWith('\0')) return false;
    return docsOnly(changes.slice(0, -1).split('\0'));
  } catch { return false; }
}

export function checkResults(needs) {
  assert.equal(needs.changes?.result, 'success', 'Classification/fast checks must succeed');
  for (const job of ['security', 'codeql']) assert.equal(needs[job]?.result, 'success', `Unexpected ${job} result`);
  const docs = needs.changes.outputs?.docs;
  assert.ok(docs === 'true' || docs === 'false', 'Missing or invalid classification');
  for (const job of ['native', 'integration', 'mcp']) assert.equal(needs[job]?.result, docs === 'true' ? 'skipped' : 'success', `Unexpected ${job} result`);
}

function checkCodeql() {
  const language = process.env.CODEQL_LANGUAGE;
  assert.ok(language === 'javascript-typescript' || language === 'actions');
  const file = language === 'actions' ? 'actions.sarif' : 'javascript.sarif';
  const dir = resolve(process.env.RUNNER_TEMP, 'codeql-results');
  const reports = readdirSync(dir, { withFileTypes: true }).filter(entry => entry.name.endsWith('.sarif'));
  assert.ok(reports.length === 1 && reports[0].isFile() && reports[0].name === file);
  const report = JSON.parse(readFileSync(resolve(dir, file), 'utf8'));
  assert.ok(report.version === '2.1.0' && Array.isArray(report.runs) && report.runs.length > 0);
  for (const { tool, invocations, results } of report.runs) {
    assert.ok(tool?.driver?.name === 'CodeQL');
    if (invocations !== undefined) assert.ok(Array.isArray(invocations) && invocations.every(item => item.executionSuccessful === true));
    assert.ok(Array.isArray(results) && results.length === 0);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv[2] === 'gate') checkResults(JSON.parse(process.env.CI_NEEDS));
  else if (process.argv[2] === 'codeql') {
    try { checkCodeql(); } catch { throw Error('Missing, invalid or unclean CodeQL report'); }
  }
  else {
    const docs = classify({ event: process.env.GITHUB_EVENT_NAME, base: process.env.PR_BASE, head: process.env.PR_HEAD });
    appendFileSync(process.env.GITHUB_OUTPUT, `docs=${docs}\n`);
    console.log(docs ? 'Documentation fast checks; runtime lanes are not required.' : 'Full verification required.');
  }
}
