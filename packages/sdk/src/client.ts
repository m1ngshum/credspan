import { createClient as createFetchClient, type Config } from './generated/client/index.js';

export function createClientConfig(config?: Config): Config {
  return { ...config, redirect: config?.redirect ?? 'error' };
}

export function createClient(config?: Config) {
  return createFetchClient(createClientConfig(config));
}
