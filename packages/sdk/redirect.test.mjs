import assert from 'node:assert/strict';
import { test } from 'node:test';
import { client as defaultClient } from './dist/generated/client.gen.js';
import { createClient, getIssuanceStatus } from './dist/index.js';

test('SDK configuration updates preserve the redirect policy when redirect is undefined', async t => {
  const customClient = createClient();
  const clients = [
    { name: 'exported createClient', client: customClient, options: { client: customClient } },
    { name: 'generated default client', client: defaultClient, options: {} },
  ];

  for (const { name, client, options } of clients) {
    await t.test(name, async t => {
      const initialRedirect = client.getConfig().redirect;
      assert.equal(initialRedirect, 'error');
      t.after(() => client.setConfig({ redirect: initialRedirect }));

      for (const redirect of ['error', 'manual', 'follow']) {
        if (redirect !== 'error') client.setConfig({ redirect });
        assert.equal(client.setConfig({ redirect: undefined }).redirect, redirect);

        for (const requestOptions of [{}, { redirect: undefined }]) {
          const { request } = await getIssuanceStatus({
            ...options,
            ...requestOptions,
            baseUrl: 'https://example.test',
            path: { id: 'test-session' },
            fetch: async () => new Response(null, { status: 204 }),
            throwOnError: true,
          });
          assert.equal(request.redirect, redirect);
        }
      }
    });
  }
});
