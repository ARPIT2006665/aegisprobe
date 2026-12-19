import { sendHttpRequest } from './httpAuditor.js';

function normalizeSameOriginUrl(rawHref, baseUrl, expectedOrigin = null) {
  try {
    const u = new URL(rawHref, baseUrl);
    const targetOrigin = expectedOrigin || new URL(baseUrl).origin;
    if (u.origin !== targetOrigin) return null;
    if (!['http:', 'https:'].includes(u.protocol)) return null;
    u.hash = '';
    return u.toString();
  } catch {
    return null;
  }
}

export function extractHtmlDiscoveryLinks(html, pageUrl, baseOrigin) {
  const pageLinks = new Set();
  const formActions = new Set();
  const scriptSrcs = new Set();

  const hrefRe = /<(?:a|link|area)\b[^>]*\bhref\s*=\s*['"]([^'"]+)['"]/gi;
  let m;
  while ((m = hrefRe.exec(html)) !== null) {
    const norm = normalizeSameOriginUrl(m[1], pageUrl, baseOrigin);
    if (norm && norm.startsWith(baseOrigin)) pageLinks.add(norm);
  }

  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  const formDescriptors = [];
  while ((m = formRe.exec(html)) !== null) {
    const attrs = m[1] || '';
    const inner = m[2] || '';
    const actionMatch = attrs.match(/\baction\s*=\s*['"]?([^'"\s>]+)/i);
    const methodMatch = attrs.match(/\bmethod\s*=\s*['"]?([a-z]+)/i);
    const actionTarget = actionMatch?.[1] || pageUrl;
    const norm = normalizeSameOriginUrl(actionTarget, pageUrl, baseOrigin);
    if (norm && norm.startsWith(baseOrigin)) {
      formActions.add(norm);
      const inputNames = [];
      const inputRe = /<(?:input|select|textarea)\b[^>]*\bname\s*=\s*['"]?([^'"\s>]+)/gi;
      let im;
      while ((im = inputRe.exec(inner)) !== null) {
        if (im[1]) inputNames.push(im[1]);
      }
      formDescriptors.push({
        action: norm,
        method: (methodMatch?.[1] || 'GET').toUpperCase(),
        params: Array.from(new Set(inputNames)).slice(0, 12),
      });
    }
  }

  const scriptRe = /<script\b[^>]*\bsrc\s*=\s*['"]([^'"]+)['"]/gi;
  while ((m = scriptRe.exec(html)) !== null) {
    const norm = normalizeSameOriginUrl(m[1], pageUrl, baseOrigin);
    if (norm && norm.startsWith(baseOrigin)) scriptSrcs.add(norm);
  }

  return {
    pageLinks: Array.from(pageLinks),
    formActions: Array.from(formActions),
    formDescriptors,
    scriptSrcs: Array.from(scriptSrcs),
  };
}

export function extractJsApiRoutes(jsCode) {
  const routes = new Set();
  const routeRe = /(?:fetch|axios\.(?:get|post|put|patch|delete)|open\s*\(\s*['"][A-Z]+['"]\s*,|\burl\s*:)\s*['"`](\/(?:api|v\d+|graphql|admin|auth|user|users|profile|account|order|orders)[^'"`\s)]*)['"`]/gi;
  let m;
  while ((m = routeRe.exec(String(jsCode || ''))) !== null) {
    routes.add(m[1]);
  }
  const literalApiRe = /['"`](\/(?:api|v[1-9]|internal)\/[a-zA-Z0-9_./{}:-]+)['"`]/g;
  while ((m = literalApiRe.exec(String(jsCode || ''))) !== null) {
    routes.add(m[1]);
  }
  return Array.from(routes).slice(0, 60);
}

export function extractOpenApiPaths(openApiJson) {
  const endpoints = [];
  if (!openApiJson || typeof openApiJson !== 'object' || !openApiJson.paths) return endpoints;
  const basePath = typeof openApiJson.basePath === 'string' && openApiJson.basePath !== '/'
    ? openApiJson.basePath.replace(/\/+$/, '')
    : '';
  for (const [routePath, methodsObj] of Object.entries(openApiJson.paths)) {
    const normalizedPath = `${basePath}${routePath.startsWith('/') ? routePath : `/${routePath}`}`.replace(/\{[^}]+\}/g, '1');
    const methods = methodsObj && typeof methodsObj === 'object' ? Object.keys(methodsObj).map((k) => k.toUpperCase()) : ['GET'];
    endpoints.push({ path: normalizedPath, methods });
  }
  return endpoints.slice(0, 80);
}

/**
 * Crawls a same-origin web application safely (BFS + robots/sitemap + OpenAPI/Swagger + JS route mining).
 * @param {string} baseUrl
 * @param {{ maxPages?: number, timeoutMs?: number, requester?: Function }} [options]
 */
export async function crawlSite(baseUrl, options = {}) {
  const parsedBase = new URL(baseUrl);
  const origin = parsedBase.origin;
  const maxPages = options.maxPages || 15;
  const timeoutMs = options.timeoutMs || 3500;
  const requester = options.requester || sendHttpRequest;

  const visited = new Set();
  const queue = [parsedBase.toString()];
  const discoveredRoutes = new Set([parsedBase.pathname || '/']);
  const apiEndpoints = new Set();
  const formTargets = new Set();
  const parameterizedUrls = new Set();
  const discoveredParams = new Set();
  const formDescriptorsMap = new Map();
  const scriptsScanned = new Set();
  const openApiSpecs = [];

  if (parsedBase.search) {
    parameterizedUrls.add(parsedBase.toString());
    for (const k of parsedBase.searchParams.keys()) discoveredParams.add(k);
  }

  // 1. Seed from robots.txt and sitemap.xml
  try {
    const robots = await requester(`${origin}/robots.txt`, { method: 'GET', timeoutMs });
    if (robots.statusCode === 200 && robots.body) {
      for (const line of robots.body.split(/\r?\n/)) {
        const m = line.match(/^(?:Allow|Disallow)\s*:\s*(\/\S*)/i);
        if (m && !m[1].includes('*')) {
          discoveredRoutes.add(m[1]);
          if (queue.length < maxPages) queue.push(`${origin}${m[1]}`);
        }
      }
    }
  } catch {
    // non-fatal
  }

  try {
    const sitemap = await requester(`${origin}/sitemap.xml`, { method: 'GET', timeoutMs });
    if (sitemap.statusCode === 200 && /<urlset|<sitemapindex/i.test(sitemap.body)) {
      const locRe = /<loc>\s*([^<\s]+)\s*<\/loc>/gi;
      let lm;
      while ((lm = locRe.exec(sitemap.body)) !== null && queue.length < maxPages * 2) {
        const norm = normalizeSameOriginUrl(lm[1], origin);
        if (norm) {
          discoveredRoutes.add(new URL(norm).pathname);
          queue.push(norm);
        }
      }
    }
  } catch {
    // non-fatal
  }

  // 2. Discover & parse OpenAPI / Swagger specs
  for (const specPath of ['/openapi.json', '/swagger.json', '/v2/api-docs']) {
    try {
      const specRes = await requester(`${origin}${specPath}`, { method: 'GET', timeoutMs });
      if (specRes.statusCode === 200 && (specRes.body.includes('"openapi"') || specRes.body.includes('"swagger"'))) {
        const parsedSpec = JSON.parse(specRes.body);
        const extracted = extractOpenApiPaths(parsedSpec);
        if (extracted.length > 0) {
          openApiSpecs.push(specPath);
          for (const ep of extracted) {
            apiEndpoints.add(ep.path);
            discoveredRoutes.add(ep.path);
          }
        }
      }
    } catch {
      // ignore non-JSON specs
    }
  }

  // 3. Breadth-first same-origin HTML + JS bundle crawl
  while (queue.length > 0 && visited.size < maxPages) {
    const currentUrl = queue.shift();
    if (!currentUrl || visited.has(currentUrl)) continue;
    visited.add(currentUrl);

    let res;
    try {
      res = await requester(currentUrl, { method: 'GET', timeoutMs });
    } catch {
      continue;
    }

    const ctype = String(res.headers?.['content-type'] || '').toLowerCase();
    if (!res.body || (!ctype.includes('html') && !ctype.includes('javascript') && !/<html/i.test(res.body.slice(0, 200)))) {
      continue;
    }

    const { pageLinks, formActions, formDescriptors = [], scriptSrcs } = extractHtmlDiscoveryLinks(res.body, currentUrl, origin);
    for (const f of formActions) {
      formTargets.add(f);
      discoveredRoutes.add(new URL(f).pathname);
    }
    for (const fd of formDescriptors) {
      for (const param of fd.params) discoveredParams.add(param);
      const key = `${fd.method}:${fd.action}`;
      if (!formDescriptorsMap.has(key) && formDescriptorsMap.size < 25) {
        formDescriptorsMap.set(key, fd);
      }
      if (fd.method === 'GET' && fd.params.length > 0 && parameterizedUrls.size < 30) {
        try {
          const fu = new URL(fd.action);
          for (const param of fd.params) {
            if (!fu.searchParams.has(param)) fu.searchParams.set(param, 'test');
          }
          parameterizedUrls.add(fu.toString());
        } catch {
          // ignore malformed form URL
        }
      }
    }

    for (const nextLink of pageLinks) {
      const parsedNext = new URL(nextLink);
      const p = parsedNext.pathname;
      discoveredRoutes.add(p);
      if (parsedNext.search) {
        if (parameterizedUrls.size < 30) parameterizedUrls.add(nextLink);
        for (const k of parsedNext.searchParams.keys()) discoveredParams.add(k);
      }
      if (/^\/(?:api|v\d+|graphql)/i.test(p)) apiEndpoints.add(p);
      if (!visited.has(nextLink) && queue.length + visited.size < maxPages * 2 && !/\.(?:png|jpg|jpeg|gif|svg|css|woff2?|pdf|zip|map)$/i.test(p)) {
        queue.push(nextLink);
      }
    }

    for (const jsUrl of scriptSrcs) {
      if (scriptsScanned.has(jsUrl) || scriptsScanned.size >= 10) continue;
      scriptsScanned.add(jsUrl);
      try {
        const jsRes = await requester(jsUrl, { method: 'GET', timeoutMs });
        if (jsRes.statusCode >= 200 && jsRes.statusCode < 400 && jsRes.body) {
          for (const apiRoute of extractJsApiRoutes(jsRes.body)) {
            apiEndpoints.add(apiRoute);
            discoveredRoutes.add(apiRoute);
          }
        }
      } catch {
        // ignore script fetch failure
      }
    }
  }

  return {
    pagesCrawled: visited.size,
    discoveredRoutes: Array.from(discoveredRoutes).sort(),
    apiEndpoints: Array.from(apiEndpoints).sort(),
    formTargets: Array.from(formTargets).sort(),
    parameterizedUrls: Array.from(parameterizedUrls).sort(),
    discoveredParams: Array.from(discoveredParams).sort(),
    formDescriptors: Array.from(formDescriptorsMap.values()),
    scriptsAnalyzed: scriptsScanned.size,
    openApiSpecs,
  };
}
