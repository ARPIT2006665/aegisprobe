import crypto from 'node:crypto';

function toCycloneDxSeverity(sev) {
  const s = String(sev || 'MEDIUM').toLowerCase();
  if (['critical', 'high', 'medium', 'low', 'info'].includes(s)) return s;
  return 'medium';
}

function makeNpmPurl(name, version) {
  const cleanVer = String(version || '').replace(/^[\^~>=<\s]+/, '');
  const encodedName = name.startsWith('@') ? `%40${name.slice(1)}` : name;
  return cleanVer ? `pkg:npm/${encodedName}@${cleanVer}` : `pkg:npm/${encodedName}`;
}

function makePypiPurl(name, version) {
  const cleanVer = String(version || '').replace(/^[=<>~!\s]+/, '');
  return cleanVer ? `pkg:pypi/${name.toLowerCase()}@${cleanVer}` : `pkg:pypi/${name.toLowerCase()}`;
}

/**
 * Generates an industry-standard CycloneDX v1.5 JSON SBOM from AegisProbe dependency audit data.
 * @param {object} depReport
 */
export function buildCycloneDxSbom(depReport) {
  const componentsMap = new Map();
  const packages = Array.isArray(depReport?.sbomComponents) ? depReport.sbomComponents : [];

  for (const pkg of packages) {
    if (!pkg?.name) continue;
    const eco = String(pkg.ecosystem || 'npm').toLowerCase();
    const cleanVer = String(pkg.version || '').replace(/^[\^~>=<\s]+/, '') || '0.0.0';
    const purl = eco === 'pypi' ? makePypiPurl(pkg.name, cleanVer) : makeNpmPurl(pkg.name, cleanVer);
    if (componentsMap.has(purl)) continue;

    const comp = {
      type: 'library',
      'bom-ref': purl,
      name: pkg.name,
      version: cleanVer,
      purl,
    };

    if (pkg.license) {
      comp.licenses = [{ license: { id: String(pkg.license) } }];
    }

    if (typeof pkg.integrity === 'string' && pkg.integrity.startsWith('sha512-')) {
      const hex = Buffer.from(pkg.integrity.slice(7), 'base64').toString('hex');
      if (hex) comp.hashes = [{ alg: 'SHA-512', content: hex }];
    }

    componentsMap.set(purl, comp);
  }

  const vulnerabilities = [];
  for (const cve of depReport?.cveMatches || []) {
    const pkgStr = String(cve.package || '');
    const match = pkgStr.match(/^(npm|PyPI):(.+?)@([^@]+)$/i);
    let ref = null;
    if (match) {
      ref = match[1].toLowerCase() === 'pypi' ? makePypiPurl(match[2], match[3]) : makeNpmPurl(match[2], match[3]);
    }
    vulnerabilities.push({
      id: cve.cve || cve.id,
      source: {
        name: cve.kev ? 'OSV.dev + CISA KEV' : 'OSV.dev',
        url: `https://osv.dev/vulnerability/${encodeURIComponent(cve.id)}`,
      },
      ratings: [
        {
          severity: toCycloneDxSeverity(cve.severity),
          ...(typeof cve.epss === 'number' ? { score: Number((cve.epss * 10).toFixed(1)), method: 'other' } : {}),
        },
      ],
      description: cve.summary || '',
      ...(ref ? { affects: [{ ref }] } : {}),
    });
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: depReport?.completedAt || new Date().toISOString(),
      tools: [
        {
          vendor: 'AegisProbe',
          name: 'AegisProbe',
          version: depReport?.version || '3.0.0',
        },
      ],
      component: {
        type: 'application',
        name: depReport?.projectName || depReport?.rootDir || 'application',
      },
    },
    components: Array.from(componentsMap.values()),
    ...(vulnerabilities.length > 0 ? { vulnerabilities } : {}),
  };
}

export function formatSbomReport(depReport) {
  return JSON.stringify(buildCycloneDxSbom(depReport), null, 2);
}
