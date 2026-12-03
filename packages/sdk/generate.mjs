import { rm, access, readFile, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
// The upstream CLI can exit zero on invalid input; stale output must never hide a failed generation.
await rm(new URL('./src/generated/', import.meta.url), { recursive: true, force: true });
execFileSync('openapi-ts', [], { stdio: 'inherit' });
for (const file of ['sdk.gen.ts', 'types.gen.ts', 'client.gen.ts']) await access(new URL(`./src/generated/${file}`, import.meta.url));

// Preserve the configured redirect policy when a caller forwards an undefined option.
const transport = new URL('./src/generated/client/client.gen.ts', import.meta.url);
const source = await readFile(transport, 'utf8');
const requestSecurity = '    if (opts.security) {';
if (source.split(requestSecurity).length !== 2) throw new Error('Expected one generated request security check');
await writeFile(transport, source.replace(
  requestSecurity,
  '    if (opts.redirect === undefined) {\n      opts.redirect = _config.redirect;\n    }\n\n' + requestSecurity,
));

const utils = new URL('./src/generated/client/utils.gen.ts', import.meta.url);
const utilsSource = await readFile(utils, 'utf8');
const configMerge = '  const config = { ...a, ...b };';
if (utilsSource.split(configMerge).length !== 2) throw new Error('Expected one generated config merge');
await writeFile(utils, utilsSource.replace(
  configMerge,
  configMerge + '\n  if (config.redirect === undefined) {\n    config.redirect = a.redirect;\n  }',
));
