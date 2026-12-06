import https from 'node:https';
import net from 'node:net';

export const CISA_KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const EPSS_API_URL = 'https://api.first.org/data/v1/epss';
export const CRTSH_URL = 'https://crt.sh/';

const KEV_CACHE_TTL_MS = 6 * 60 * 60 * 1000;
let kevCache = { fetchedAt: 0, catalog: null };

function defaultJsonGetFetcher(url, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      {
        headers: {
          Accept: 'application/json',
          'User-Agent': 'AegisProbe-ThreatIntel/2.0',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on('data', (c) => {
          if (total < 15 * 1024 * 1024) {
            chunks.push(c);
            total += c.length;
          }
        });
        res.on('end', () => {
          if ((res.statusCode || 0) >= 400) {
            reject(new Error(`HTTP ${res.statusCode} from ${url}`));
            return;
          }
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error(`Request timed out for ${url}`)));
    req.on('error', reject);
  });
}

/**
 * Fetches CISA Known Exploited Vulnerabilities (KEV) catalog and indexes entries by CVE ID.
 * @param {{ timeoutMs?: number, kevFetcher?: Function, useCache?: boolean }} [options]
 */
export async function fetchCisaKevCatalog(options = {}) {
  const timeoutMs = options.timeoutMs || 6000;
  const useCache = options.useCache !== false && !options.kevFetcher;

  if (useCache && kevCache.catalog && Date.now() - kevCache.fetchedAt < KEV_CACHE_TTL_MS) {
    return kevCache.catalog;
  }

  const fetcher = options.kevFetcher || defaultJsonGetFetcher;
  const data = await fetcher(CISA_KEV_URL, timeoutMs);
  const map = new Map();
  const list = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
  for (const item of list) {
    const cve = String(item?.cveID || '').trim().toUpperCase();
    if (!cve) continue;
    map.set(cve, {
      cveID: cve,
      vendorProject: item.vendorProject || '',
      product: item.product || '',
      vulnerabilityName: item.vulnerabilityName || '',
      dateAdded: item.dateAdded || '',
      dueDate: item.dueDate || '',
      requiredAction: item.requiredAction || '',
      knownRansomwareCampaignUse: item.knownRansomwareCampaignUse || 'Unknown',
    });
  }

  if (useCache) {
    kevCache = { fetchedAt: Date.now(), catalog: map };
  }
  return map;
}

/**
 * Fetches FIRST EPSS exploitation probability scores for CVE identifiers (free, unauthenticated JSON API).
 * @param {string[]} cveIds
 * @param {{ timeoutMs?: number, epssFetcher?: Function }} [options]
 */
export async function fetchEpssScores(cveIds, options = {}) {
  const timeoutMs = options.timeoutMs || 6000;
  const fetcher = options.epssFetcher || defaultJsonGetFetcher;
  const unique = Array.from(
    new Set(
      (cveIds || [])
        .map((id) => String(id || '').trim().toUpperCase())
        .filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id)),
    ),
  );

  const map = new Map();
  for (let i = 0; i < unique.length; i += 50) {
    const batch = unique.slice(i, i + 50);
    const url = `${EPSS_API_URL}?cve=${encodeURIComponent(batch.join(','))}`;
    const resp = await fetcher(url, timeoutMs);
    const rows = Array.isArray(resp?.data) ? resp.data : [];
    for (const row of rows) {
      const cve = String(row?.cve || '').trim().toUpperCase();
      if (!cve) continue;
      map.set(cve, {
        epss: Number(row.epss) || 0,
        percentile: Number(row.percentile) || 0,
        date: row.date || null,
      });
    }
  }
  return map;
}

/**
 * Queries crt.sh Certificate Transparency JSON logs to discover passive subdomains for a public domain.
 * @param {string} domain
 * @param {{ timeoutMs?: number, ctFetcher?: Function, limit?: number }} [options]
 */
export async function fetchCtSubdomains(domain, options = {}) {
  const clean = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
  if (!clean || clean === 'localhost' || net.isIP(clean)) {
    return { domain: clean, subdomains: [], entriesCount: 0 };
  }

  const timeoutMs = options.timeoutMs || 6000;
  const limit = options.limit || 100;
  const fetcher = options.ctFetcher || defaultJsonGetFetcher;
  const url = `${CRTSH_URL}?q=${encodeURIComponent(`%.${clean}`)}&output=json`;
  const rows = await fetcher(url, timeoutMs);

  const discovered = new Set();
  const list = Array.isArray(rows) ? rows : [];
  for (const row of list) {
    const candidates = [
      ...String(row?.name_value || '').split(/\r?\n/),
      String(row?.common_name || ''),
    ];
    for (const raw of candidates) {
      const sub = raw.trim().toLowerCase().replace(/^\*\./, '');
      if (!sub || sub.includes(' ')) continue;
      if (sub === clean || sub.endsWith(`.${clean}`)) {
        discovered.add(sub);
      }
      if (discovered.size >= limit) break;
    }
    if (discovered.size >= limit) break;
  }

  return {
    domain: clean,
    subdomains: Array.from(discovered).sort(),
    entriesCount: list.length,
  };
}
