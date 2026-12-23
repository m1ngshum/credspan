import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { docker, OperationError, type DockerBoundary } from './process.js';
export const root = fileURLToPath(new URL('../../../../', import.meta.url));
const patchDigest = z.string().regex(/^[a-f0-9]{64}$/);
export const runtimeProfile = z.strictObject({
  repository: z.literal('https://github.com/m1ngshum/credspan'),
  apiSource: z.string().regex(/^[a-f0-9]{40}$/),
  peerPatch: patchDigest,
  peerDependencyPatch: patchDigest,
});
export async function cachedImages(boundary: DockerBoundary, signal?: AbortSignal) {
  const images = JSON.parse(await readFile(new URL('../../../../ops/images.json', import.meta.url), 'utf8'));
  const parsed = runtimeProfile.safeParse(JSON.parse(await readFile(new URL('../../runtime.json', import.meta.url), 'utf8')));
  if (!parsed.success) throw new OperationError('unavailable');
  const profile = parsed.data;
  const inspect = async (ref: string) => JSON.parse(await docker(boundary, ['image', 'inspect', ref, '--format', '{{json .}}'], { signal }));
  const api = await inspect('credspan-api:local');
  if (api.Architecture !== (process.arch === 'x64' ? 'amd64' : process.arch) || api.Config.Labels?.['org.opencontainers.image.source'] !== profile.repository || api.Config.Labels?.['org.opencontainers.image.revision'] !== profile.apiSource || !/^sha256:[a-f0-9]{64}$/.test(api.Id)) throw new OperationError('unavailable');
  const peer = await inspect(images.wallet);
  const labels = peer.Config.Labels;
  if (labels?.['credspan.probe.patch.sha256'] !== profile.peerPatch ||
      labels?.['credspan.dependencies.patch.sha256'] !== profile.peerDependencyPatch ||
      !images.walletPackages || labels?.['credspan.os.packages'] !== images.walletPackages) throw new OperationError('unavailable');
  await inspect(images.postgres); await inspect(images.caddy);
  return { api: api.Id as string, apiSource: profile.apiSource, peer: peer.Id as string };
}
