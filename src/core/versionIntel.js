import { createFinding } from './scoring.js';
import { scoreToSeverity, calculateCvss31Score } from './cvss.js';

/**
 * Offline catalog of software versions with publicly weaponised vulnerabilities.
 * Only exact, well-documented version matches are listed. Version banners can be spoofed and Linux
 * distributions often backport fixes without changing the version string, so every match is reported
 * as "needs verification" rather than confirmed.
 */
export const KNOWN_EXPLOITED_VERSIONS = [
  {
    key: 'CVE-2021-41773',
    product: 'Apache HTTP Server 2.4.49',
    pattern: /\bApache\/2\.4\.49\b/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    kev: true,
    summary: 'Path traversal (and RCE when mod_cgi is enabled) via encoded "/.%2e/" sequences.',
    fix: 'Upgrade Apache HTTP Server to 2.4.51 or later and ensure "Require all denied" protects the filesystem root.',
    confidence: 'MEDIUM',
  },
  {
    key: 'CVE-2021-42013',
    product: 'Apache HTTP Server 2.4.50',
    pattern: /\bApache\/2\.4\.50\b/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    kev: true,
    summary: 'Incomplete fix for CVE-2021-41773: double-encoded path traversal leading to RCE.',
    fix: 'Upgrade Apache HTTP Server to 2.4.51 or later.',
    confidence: 'MEDIUM',
  },
  {
    key: 'PHP-8.1.0-DEV-BACKDOOR',
    product: 'PHP 8.1.0-dev (backdoored build)',
    pattern: /\bPHP\/8\.1\.0-dev\b/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    kev: false,
    summary: 'Supply-chain backdoor in the php-src git server (March 2021) allows RCE via a crafted "User-Agentt" header.',
    fix: 'Replace this build with an official stable PHP release immediately.',
    confidence: 'MEDIUM',
  },
  {
    key: 'CVE-2017-7269',
    product: 'Microsoft IIS 6.0',
    pattern: /\bMicrosoft-IIS\/6\.0\b/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    kev: true,
    summary: 'WebDAV ScStoragePathFromUrl buffer overflow allowing remote code execution.',
    fix: 'Decommission IIS 6.0 (end of life) and migrate to a supported Windows Server / IIS version.',
    confidence: 'MEDIUM',
  },
  {
    key: 'CVE-2011-2523',
    product: 'vsftpd 2.3.4',
    pattern: /\bvsFTPd 2\.3\.4\b/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    kev: false,
    summary: 'Backdoored release opens a root shell on port 6200 when a username ends in ":)".',
    fix: 'Replace vsftpd 2.3.4 with a current release from a trusted source.',
    confidence: 'MEDIUM',
  },
  {
    key: 'CVE-2015-3306',
    product: 'ProFTPD 1.3.5',
    pattern: /\bProFTPD 1\.3\.5(?![a-z0-9.])/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    kev: false,
    summary: 'mod_copy SITE CPFR/CPTO lets unauthenticated users copy arbitrary files, commonly chained to RCE.',
    fix: 'Upgrade ProFTPD to 1.3.5a or later, or disable mod_copy.',
    confidence: 'MEDIUM',
  },
  {
    key: 'CVE-2019-10149',
    product: 'Exim 4.87 - 4.91',
    pattern: /\bExim 4\.(?:8[7-9]|9[01])(?![0-9])/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    kev: true,
    summary: '"Return of the WIZard": recipient address expansion allows remote command execution.',
    fix: 'Upgrade Exim to 4.92 or later.',
    confidence: 'MEDIUM',
  },
  {
    key: 'CVE-2024-6387',
    product: 'OpenSSH 8.5p1 - 9.7p1',
    pattern: /\bOpenSSH_(?:8\.[5-9]|9\.[0-7])p1\b/i,
    cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
    kev: false,
    summary: '"regreSSHion" signal-handler race in sshd allowing unauthenticated RCE as root on glibc Linux.',
    fix: 'Upgrade OpenSSH to 9.8p1+ (or the patched distro package), or set LoginGraceTime 0 as a temporary mitigation.',
    // Distros (Ubuntu, Debian, RHEL) shipped patched packages that keep the same upstream version string.
    confidence: 'LOW',
  },
  {
    key: 'CVE-2014-0160',
    product: 'OpenSSL 1.0.1 - 1.0.1f (Heartbleed)',
    pattern: /\bOpenSSL\/1\.0\.1(?:[a-f])?(?![a-z0-9.])/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    kev: true,
    summary: 'TLS Heartbeat out-of-bounds read leaks server private keys and process memory.',
    fix: 'Upgrade OpenSSL to 1.0.1g+ (prefer OpenSSL 3.x), reissue TLS certificates, and rotate session keys.',
    confidence: 'LOW',
  },
  {
    key: 'CVE-2024-4577',
    product: 'PHP 8.1 / 8.2 / 8.3 (Windows CGI Argument Injection)',
    pattern: /\bPHP\/(?:8\.1\.(?:[0-9]|1\d|2[0-8])|8\.2\.(?:[0-9]|1\d)|8\.3\.[0-7])(?![0-9.])/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    kev: true,
    summary: 'Best-Fit character encoding bypass on Windows PHP-CGI allows unauthenticated RCE.',
    fix: 'Upgrade to PHP 8.1.29+, 8.2.20+, or 8.3.8+ (only applies to Windows CGI deployments).',
    confidence: 'LOW',
  },
  {
    key: 'CVE-2020-1938',
    product: 'Apache Tomcat 8.5 (< 8.5.51) / 9.0 (< 9.0.31) Ghostcat',
    pattern: /\bApache Tomcat\/(?:8\.5\.(?:[0-9]|[1-4]\d|50)|9\.0\.(?:[0-9]|[12]\d|30))(?![0-9.])/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    kev: true,
    summary: 'AJP connector file read/inclusion vulnerability (Ghostcat) when AJP port 8009 is exposed.',
    fix: 'Upgrade Tomcat to 8.5.51+ / 9.0.31+ and disable or secret-protect the AJP connector.',
    confidence: 'LOW',
  },
  {
    key: 'CVE-2021-40438',
    product: 'Apache HTTP Server 2.4.48 (mod_proxy SSRF)',
    pattern: /\bApache\/2\.4\.48\b/i,
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
    kev: true,
    summary: 'mod_proxy SSRF via crafted unix: UDS URI parameter allows forwarding requests to internal services.',
    fix: 'Upgrade Apache HTTP Server to 2.4.51 or later.',
    confidence: 'MEDIUM',
  },
];

/**
 * Matches collected version banners (HTTP Server / X-Powered-By headers and TCP service banners)
 * against the known-exploited catalog.
 * @param {Array<{ source: string, value: string, location?: string }>} banners
 */
export function matchKnownExploitedVersions(banners) {
  const findings = [];
  const seen = new Set();

  for (const banner of banners || []) {
    const value = String(banner?.value || '');
    if (!value) continue;
    for (const entry of KNOWN_EXPLOITED_VERSIONS) {
      if (!entry.pattern.test(value)) continue;
      const dedupeKey = entry.key; // one finding per vulnerability per target, first (most specific) banner wins
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      const severity = scoreToSeverity(calculateCvss31Score(entry.cvss).score);
      const isCve = entry.key.startsWith('CVE-');
      findings.push(
        createFinding({
          id: `FP-KNOWN-EXPLOITED-${entry.key}`,
          category: 'Known Exploited Software',
          title: `${entry.product} Fingerprinted${isCve ? ` (${entry.key})` : ''}${entry.kev ? ' [CISA KEV]' : ''}`,
          severity,
          cvss: entry.cvss,
          confidence: entry.confidence,
          verified: false,
          description: `${banner.source} advertises "${value}", which matches ${entry.product}. ${entry.summary} Version strings can be spoofed or patched by distribution backports, so confirm the installed build before reporting.`,
          evidence: `${banner.source}: ${value}`,
          location: banner.location || '',
          remediation: entry.fix,
          cwe: 'CWE-1104',
          owasp: 'A06:2021-Vulnerable and Outdated Components',
          references: isCve ? [`https://nvd.nist.gov/vuln/detail/${entry.key}`] : [],
        }),
      );
    }
  }

  return findings;
}
