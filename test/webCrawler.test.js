import test from 'node:test';
import assert from 'node:assert/strict';
import { crawlSite, extractJsApiRoutes, extractOpenApiPaths } from '../src/scanners/webCrawler.js';
import { startVulnerableTarget } from '../src/demo/vulnerableTarget.js';

test('extractJsApiRoutes and extractOpenApiPaths extract API endpoints cleanly', () => {
  const routes = extractJsApiRoutes(`
    fetch('/api/v1/orders');
    axios.post("/api/auth/refresh", {});
    const path = "/internal/flags";
  `);
  assert.ok(routes.includes('/api/v1/orders'));
  assert.ok(routes.includes('/api/auth/refresh'));
  assert.ok(routes.includes('/internal/flags'));

  const specRoutes = extractOpenApiPaths({
    basePath: '/v2',
    paths: { '/users/{id}': { get: {} } },
  });
  assert.deepEqual(specRoutes, [{ path: '/v2/users/1', methods: ['GET'] }]);
});

test('crawlSite discovers pages, OpenAPI endpoints, sitemap, and form actions on vulnerable target', async () => {
  const demo = await startVulnerableTarget({ port: 0 });
  try {
    const crawl = await crawlSite(demo.url, { maxPages: 10 });
    assert.ok(crawl.pagesCrawled >= 1);
    assert.ok(crawl.openApiSpecs.includes('/openapi.json'));
    assert.ok(crawl.apiEndpoints.includes('/api/profile/1001'));
    assert.ok(crawl.apiEndpoints.includes('/api/profile/1002'));
    assert.ok(crawl.discoveredRoutes.includes('/login'));
  } finally {
    await demo.close();
  }
});
