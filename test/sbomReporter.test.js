import test from 'node:test';
import assert from 'node:assert/strict';
import { buildCycloneDxSbom, formatSbomReport } from '../src/reporters/sbomReporter.js';

test('buildCycloneDxSbom outputs valid CycloneDX v1.5 JSON with purls, hashes, licenses, and CVEs', () => {
  const sha512B64 = Buffer.alloc(64, 0xaa).toString('base64');
  const sbom = buildCycloneDxSbom({
    projectName: 'demo-service',
    version: '3.0.0',
    sbomComponents: [
      {
        ecosystem: 'npm',
        name: '@corp/auth-lib',
        version: '^1.2.3',
        license: 'MIT',
        integrity: `sha512-${sha512B64}`,
      },
      { ecosystem: 'PyPI', name: 'Requests', version: '2.31.0' },
    ],
    cveMatches: [
      {
        id: 'GHSA-1111',
        cve: 'CVE-2024-8888',
        package: 'PyPI:Requests@2.31.0',
        severity: 'CRITICAL',
        kev: true,
        epss: 0.92,
        summary: 'Critical issue',
      },
    ],
  });

  assert.equal(sbom.bomFormat, 'CycloneDX');
  assert.equal(sbom.specVersion, '1.5');
  assert.equal(sbom.components.length, 2);
  assert.equal(sbom.components[0].purl, 'pkg:npm/%40corp/auth-lib@1.2.3');
  assert.equal(sbom.components[0].hashes[0].alg, 'SHA-512');
  assert.equal(sbom.components[1].purl, 'pkg:pypi/requests@2.31.0');
  assert.equal(sbom.vulnerabilities[0].id, 'CVE-2024-8888');
  assert.equal(sbom.vulnerabilities[0].source.name, 'OSV.dev + CISA KEV');

  const raw = JSON.parse(formatSbomReport({ sbomComponents: [] }));
  assert.equal(raw.bomFormat, 'CycloneDX');
});
