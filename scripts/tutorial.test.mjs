import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { command } from '../packages/mcp/dist/src/process.js';
import { checkDoctor, checkExample, checkNames, waitForWallet } from './tutorial.mjs';

test('wallet readiness rejects redirects and retries only the liveness request', async () => {
  const requests = [], responses = [302, 503, 200, 204];
  const server = createServer((request, response) => {
    requests.push(request.url);
    const status = responses.shift() ?? 200;
    response.writeHead(status, status === 302 ? { Location: '/unexpected' } : {});
    response.end('discarded');
  });
  await new Promise((ok, fail) => server.once('error', fail).listen(0, '127.0.0.1', ok));
  try {
    const ready = () => waitForWallet('http://127.0.0.1:' + server.address().port,
      (binary, args, timeout) => command(binary, args, { timeout }));
    await assert.rejects(ready(), /302/);
    assert.deepEqual(requests, ['/livez']);
    await ready();
    assert.deepEqual(requests, ['/livez', '/livez', '/livez']);
    await ready();
    assert.deepEqual(responses, []);
  } finally { await new Promise(ok => server.close(ok)); }
});

test('tutorial requires every doctor result for this toolchain and server', () => {
  const lines = ['Node: v26.13.1', 'Docker: 1.2.3', 'Modified wallet peer: reviewed patch and OS package labels present',
    'Local API: management contract reachable'];
  checkDoctor(lines.join('\n'), '1.2.3');
  for (const line of lines) assert.throws(() => checkDoctor(lines.filter(value => value !== line).join('\n'), '1.2.3'));
  assert.throws(() => checkDoctor(lines.join('\n'), 'different'));
});

test('tutorial requires all four exact lifecycle booleans on the final line', () => {
  const result = { issued: true, acceptedBeforeRevocation: true, acceptedAfterRevocation: false, historicalProofPreserved: true };
  checkExample('build output\n' + JSON.stringify(result));
  for (const [key, value] of Object.entries(result)) {
    for (const wrong of [!value, String(value), undefined]) assert.throws(() => checkExample(JSON.stringify({ ...result, [key]: wrong })));
  }
  assert.throws(() => checkExample(JSON.stringify(result) + '\nunexpected'));
});

test('even unlabelled default resources and a matching control volume block the tutorial', () => {
  checkNames(['other'], ['other_default'], ['other_postgres'], 'control');
  assert.throws(() => checkNames(['credspan-local-api-1'], [], [], 'control'));
  assert.throws(() => checkNames([], ['credspan-local_default'], [], 'control'));
  for (const volume of ['credspan-local_postgres', 'credspan-local_runtime_previous', 'control']) {
    assert.throws(() => checkNames([], [], [volume], 'control'));
  }
});
