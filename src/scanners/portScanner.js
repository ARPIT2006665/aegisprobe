import net from 'node:net';
import { createFinding } from '../core/scoring.js';

const PORT_SIGNATURES = {
  21: {
    service: 'FTP',
    risk: 'HIGH',
    cwe: 'CWE-319',
    note: 'FTP transmits credentials in cleartext unless FTPS is enforced.',
    remediation: 'Disable plaintext FTP and migrate to SFTP (SSH) or FTPS.',
  },
  22: { service: 'SSH', risk: 'INFO' },
  23: {
    service: 'Telnet',
    risk: 'CRITICAL',
    cwe: 'CWE-319',
    note: 'Telnet transmits all session data and passwords unencrypted.',
    remediation: 'Disable Telnet immediately and replace with SSH.',
  },
  25: { service: 'SMTP', risk: 'INFO' },
  53: { service: 'DNS', risk: 'INFO' },
  80: { service: 'HTTP', risk: 'INFO' },
  110: {
    service: 'POP3',
    risk: 'MEDIUM',
    cwe: 'CWE-319',
    note: 'Plaintext POP3 exposes mail credentials.',
    remediation: 'Enforce POP3S (995) with TLS.',
  },
  143: {
    service: 'IMAP',
    risk: 'MEDIUM',
    cwe: 'CWE-319',
    note: 'Plaintext IMAP exposes mail credentials.',
    remediation: 'Enforce IMAPS (993) with TLS.',
  },
  443: { service: 'HTTPS', risk: 'INFO' },
  445: {
    service: 'SMB',
    risk: 'HIGH',
    cwe: 'CWE-284',
    note: 'Exposed SMB ports are frequent targets for lateral movement and ransomware.',
    remediation: 'Restrict SMB access to private VPN/LAN subnets via firewall rules.',
  },
  1433: {
    service: 'MSSQL',
    risk: 'HIGH',
    cwe: 'CWE-284',
    note: 'Database port exposed to network probing.',
    remediation: 'Bind database services to localhost/private VPC and block external access.',
  },
  1521: {
    service: 'Oracle DB',
    risk: 'HIGH',
    cwe: 'CWE-284',
    note: 'Database listener exposed to network probing.',
    remediation: 'Restrict Oracle listener access via firewall and private networking.',
  },
  3000: { service: 'HTTP-Alt / Dev Server', risk: 'INFO' },
  3306: {
    service: 'MySQL',
    risk: 'HIGH',
    cwe: 'CWE-284',
    note: 'MySQL database port is reachable over TCP.',
    remediation: 'Bind MySQL to 127.0.0.1 or private subnet and require TLS client auth.',
  },
  3389: {
    service: 'RDP',
    risk: 'HIGH',
    cwe: 'CWE-284',
    note: 'Remote Desktop Protocol exposed directly to network brute-force.',
    remediation: 'Place RDP behind a VPN/Zero-Trust gateway and enforce MFA + NLA.',
  },
  4000: { service: 'HTTP-Alt', risk: 'INFO' },
  5000: { service: 'HTTP-Alt / Registry', risk: 'INFO' },
  5432: {
    service: 'PostgreSQL',
    risk: 'HIGH',
    cwe: 'CWE-284',
    note: 'PostgreSQL database port is reachable over TCP.',
    remediation: 'Restrict PostgreSQL access via pg_hba.conf and firewall rules.',
  },
  5672: {
    service: 'RabbitMQ / AMQP',
    risk: 'MEDIUM',
    cwe: 'CWE-284',
    note: 'Message broker port exposed.',
    remediation: 'Restrict AMQP port to internal services and enable TLS (5671).',
  },
  6379: {
    service: 'Redis',
    risk: 'CRITICAL',
    cwe: 'CWE-306',
    note: 'Exposed Redis instances often lack authentication and permit arbitrary data read/RCE.',
    remediation: 'Bind Redis to 127.0.0.1, enable ACL/requirepass, and block port 6379 externally.',
  },
  8000: { service: 'HTTP-Alt', risk: 'INFO' },
  8080: { service: 'HTTP-Proxy / Alt', risk: 'INFO' },
  8443: { service: 'HTTPS-Alt', risk: 'INFO' },
  9000: { service: 'App / Admin Port', risk: 'INFO' },
  9200: {
    service: 'Elasticsearch',
    risk: 'HIGH',
    cwe: 'CWE-284',
    note: 'Exposed Elasticsearch HTTP API can leak full search indices.',
    remediation: 'Enable X-Pack security/TLS and restrict port 9200 to trusted backend nodes.',
  },
  27017: {
    service: 'MongoDB',
    risk: 'CRITICAL',
    cwe: 'CWE-306',
    note: 'Exposed MongoDB ports are a leading cause of unauthenticated data breaches.',
    remediation: 'Bind MongoDB to localhost/VPC, enforce SCRAM auth, and firewall port 27017.',
  },
};

const HTTP_LIKE_PORTS = new Set([80, 443, 3000, 4000, 5000, 8000, 8080, 8443, 9000, 9200]);

function sanitizeBanner(raw) {
  return raw
    .replace(/[^\x20-\x7E\r\n]/g, '.')
    .replace(/\r?\n/g, ' | ')
    .trim()
    .slice(0, 180);
}

function probeSinglePort(hostname, port, timeoutMs, grabBanner, httpProbeSet) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    let connected = false;
    let bannerChunks = [];
    let bannerTimer = null;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      if (bannerTimer) clearTimeout(bannerTimer);
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      connected = true;
      if (!grabBanner) {
        finish({ port, state: 'open', banner: '' });
        return;
      }

      // Wait briefly for passive banner; on HTTP-like ports send lightweight HEAD probe if silent
      bannerTimer = setTimeout(() => {
        if (bannerChunks.length === 0 && httpProbeSet.has(port) && port !== 443 && port !== 8443) {
          socket.write(`HEAD / HTTP/1.0\r\nHost: ${hostname}\r\nConnection: close\r\n\r\n`);
          bannerTimer = setTimeout(() => {
            finish({
              port,
              state: 'open',
              banner: sanitizeBanner(Buffer.concat(bannerChunks).toString('utf8')),
            });
          }, 250);
        } else {
          finish({
            port,
            state: 'open',
            banner: sanitizeBanner(Buffer.concat(bannerChunks).toString('utf8')),
          });
        }
      }, 180);
    });

    socket.on('data', (chunk) => {
      if (bannerChunks.reduce((acc, b) => acc + b.length, 0) < 512) {
        bannerChunks.push(chunk);
      }
      if (bannerChunks.length > 0 && bannerChunks[0].length >= 64) {
        finish({
          port,
          state: 'open',
          banner: sanitizeBanner(Buffer.concat(bannerChunks).toString('utf8')),
        });
      }
    });

    socket.on('timeout', () => {
      if (connected) {
        finish({
          port,
          state: 'open',
          banner: sanitizeBanner(Buffer.concat(bannerChunks).toString('utf8')),
        });
      } else {
        finish({ port, state: 'filtered', banner: '' });
      }
    });

    socket.on('error', (err) => {
      if (connected) {
        finish({
          port,
          state: 'open',
          banner: sanitizeBanner(Buffer.concat(bannerChunks).toString('utf8')),
        });
      } else if (err.code === 'ENOTFOUND' || err.code === 'EAI_AGAIN') {
        finish({ port, state: 'dns_error', error: err.code, banner: '' });
      } else {
        finish({ port, state: 'closed', banner: '' });
      }
    });

    socket.connect(port, hostname);
  });
}

/**
 * Scans TCP ports on a target hostname with bounded concurrency and service banner grabbing.
 * @param {string} hostname
 * @param {number[]} ports
 * @param {{ timeoutMs?: number, concurrency?: number, grabBanner?: boolean, onProgress?: Function }} [options]
 */
export async function scanPorts(hostname, ports, options = {}) {
  const timeoutMs = options.timeoutMs || 1200;
  const concurrency = Math.max(1, Math.min(options.concurrency || 25, 64));
  const grabBanner = options.grabBanner !== false;
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
  const httpProbeSet = new Set([...HTTP_LIKE_PORTS, ...(options.httpProbePorts || [])]);

  const start = Date.now();
  const results = [];
  let cursor = 0;
  let dnsError = null;

  async function worker() {
    while (cursor < ports.length) {
      const idx = cursor++;
      const port = ports[idx];
      const probe = await probeSinglePort(hostname, port, timeoutMs, grabBanner, httpProbeSet);
      if (probe.state === 'dns_error' && !dnsError) {
        dnsError = probe.error;
      }
      results.push(probe);
      if (onProgress) {
        onProgress(results.length, ports.length, port, probe.state);
      }
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, ports.length) }, () => worker());
  await Promise.all(workers);

  const openPorts = results
    .filter((r) => r.state === 'open')
    .sort((a, b) => a.port - b.port)
    .map((r) => {
      const sig = PORT_SIGNATURES[r.port];
      let inferredService = sig ? sig.service : 'Unknown';
      if (r.banner && /SSH-/i.test(r.banner)) inferredService = 'SSH';
      else if (r.banner && /HTTP\/\d/i.test(r.banner)) inferredService = r.port === 443 || r.port === 8443 ? 'HTTPS' : 'HTTP';
      else if (r.banner && /220 .*FTP/i.test(r.banner)) inferredService = 'FTP';
      else if (r.banner && /220 .*SMTP/i.test(r.banner)) inferredService = 'SMTP';

      return {
        port: r.port,
        service: inferredService,
        banner: r.banner,
        risk: sig ? sig.risk : 'INFO',
      };
    });

  const filteredCount = results.filter((r) => r.state === 'filtered').length;
  const closedCount = results.filter((r) => r.state === 'closed').length;
  const findings = [];

  if (dnsError) {
    findings.push(
      createFinding({
        id: 'NET-DNS-ERROR',
        category: 'Network & Ports',
        title: 'Hostname DNS Resolution Failed',
        severity: 'INFO',
        description: `Unable to resolve "${hostname}" (${dnsError}) during TCP port scanning.`,
        evidence: `Error code: ${dnsError}`,
        remediation: 'Verify target hostname spelling and DNS connectivity.',
        location: hostname,
      }),
    );
  }

  for (const open of openPorts) {
    const sig = PORT_SIGNATURES[open.port];
    if (sig && sig.risk !== 'INFO') {
      findings.push(
        createFinding({
          id: `PORT-EXPOSED-${open.port}`,
          category: 'Network & Ports',
          title: `Exposed ${open.service} Service on Port ${open.port}`,
          severity: sig.risk,
          description: sig.note,
          evidence: open.banner ? `Port ${open.port}/tcp open | Banner: ${open.banner}` : `Port ${open.port}/tcp open`,
          remediation: sig.remediation,
          cwe: sig.cwe || 'CWE-284',
          owasp: 'A05:2021 Security Misconfiguration',
          location: `${hostname}:${open.port}`,
        }),
      );
    }
  }

  if (openPorts.length > 0) {
    findings.push(
      createFinding({
        id: 'PORT-OPEN-SUMMARY',
        category: 'Network & Ports',
        title: `${openPorts.length} Open TCP Port(s) Discovered`,
        severity: 'INFO',
        description: `Detected open TCP ports on ${hostname}: ${openPorts.map((p) => `${p.port}/${p.service}`).join(', ')}.`,
        evidence: openPorts.map((p) => `${p.port}/tcp (${p.service})`).join(', '),
        remediation: 'Confirm each listening port is intentionally exposed and protected by firewall rules.',
        location: hostname,
      }),
    );
  }

  return {
    hostname,
    scannedCount: ports.length,
    openPorts,
    closedCount,
    filteredCount,
    dnsError,
    durationMs: Date.now() - start,
    findings,
  };
}
