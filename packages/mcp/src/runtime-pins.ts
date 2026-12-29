import { readFile } from 'node:fs/promises';
import { isDeepStrictEqual } from 'node:util';

// Keep this reader usable by the pre-install peer checks and standalone checkout command.
const revision = '84f16d82ef3851d78a5f7dcd789280601e088789';
const common = {
  repository: 'https://github.com/m1ngshum/credspan',
  peerPatch: 'ed059fd9f91f8b371c2c35839ed5a350185ebea16d346054d286db83e05e73aa',
  peerDependencyPatch: '32cb0096a32693e17674038caa316605822c4b879e9cf5fad41008ea50b33041',
};

export async function readRuntimeProfile(file: URL | string) {
  const text = await readFile(file, 'utf8');
  let pins: unknown;
  try { pins = JSON.parse(text); } catch { throw Error('Malformed MCP runtime pins'); }
  const legacy = { ...common, apiSource: revision };
  if (!isDeepStrictEqual(pins, legacy) && !isDeepStrictEqual(pins, { ...common, revision })) {
    throw Error('Unexpected MCP runtime pins');
  }
  // The approved fields contain no whitespace. Reject duplicate keys discarded by JSON.parse.
  if (text.replace(/[ \r\n\t]/g, '') !== JSON.stringify(pins)) throw Error('Ambiguous MCP runtime pins');
  return legacy;
}

if (import.meta.main) {
  try {
    if (process.argv.length !== 2) throw Error('Unexpected arguments');
    const profile = await readRuntimeProfile(new URL('../runtime.json', import.meta.url));
    console.log(profile.apiSource);
  } catch {
    console.error('Invalid or missing MCP runtime pins');
    process.exitCode = 1;
  }
}
