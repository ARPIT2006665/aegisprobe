import net from 'node:net';

export const TOP_SECURITY_PORTS = [
  21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
  1433, 1521, 3000, 3306, 3389, 4000, 5000, 5432,
  5672, 6379, 8000, 8080, 8443, 9000, 9200, 27017,
];

const MAX_PORT_COUNT = 2048;

// RFC 1123 labels (underscore tolerated for real-world service records), max 253 chars, optional trailing dot.
const HOSTNAME_RE = /^(?=.{1,253}\.?$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*\.?$/i;

/**
 * Normalizes a user-supplied URL, hostname, or host:port into structured target metadata.
 * @param {string} rawTarget
 * @returns {{
 *   input: string,
 *   protocol: 'http:' | 'https:',
 *   hostname: string,
 *   port: number,
 *   baseUrl: string,
 *   isIp: boolean,
 *   isLocalhost: boolean,
 *   explicitScheme: boolean
 * }}
 */
export function parseTarget(rawTarget) {
  if (typeof rawTarget !== 'string' || !rawTarget.trim()) {
    throw new Error('Target URL or hostname must be a non-empty string.');
  }

  const trimmed = rawTarget.trim();
  const explicitScheme = /^https?:\/\//i.test(trimmed);

  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) && !explicitScheme) {
    throw new Error(`Unsupported protocol in target "${trimmed}". Only http:// and https:// are supported.`);
  }

  const candidateUrl = explicitScheme ? trimmed : `http://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(candidateUrl);
  } catch {
    throw new Error(`Invalid target format: "${trimmed}".`);
  }

  if (!parsed.hostname) {
    throw new Error(`Could not extract hostname from target "${trimmed}".`);
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(hostname) === 0 && !HOSTNAME_RE.test(hostname)) {
    throw new Error(
      `Invalid hostname "${hostname}" in target "${trimmed}". Use a domain (example.com), an IP address, or a full URL (https://example.com).`,
    );
  }
  const protocol = parsed.protocol === 'https:' ? 'https:' : 'http:';
  const defaultPort = protocol === 'https:' ? 443 : 80;
  const port = parsed.port ? Number(parsed.port) : defaultPort;

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port number "${parsed.port}" in target "${trimmed}".`);
  }

  const isDefaultPort =
    (protocol === 'https:' && port === 443) || (protocol === 'http:' && port === 80);
  const hostAuthority = net.isIPv6(hostname) ? `[${hostname}]` : hostname;
  const portSuffix = isDefaultPort ? '' : `:${port}`;
  const pathPart = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname.replace(/\/+$/, '') : '';
  const baseUrl = `${protocol}//${hostAuthority}${portSuffix}${pathPart}`;

  const lowerHost = hostname.toLowerCase();
  const isLocalhost =
    lowerHost === 'localhost' ||
    lowerHost === '127.0.0.1' ||
    lowerHost === '::1' ||
    lowerHost.endsWith('.localhost');

  return {
    input: trimmed,
    protocol,
    hostname,
    port,
    baseUrl,
    isIp: net.isIP(hostname) !== 0,
    isLocalhost,
    explicitScheme,
  };
}

/**
 * Parses a port specification such as "top", "80,443", or "80,443,8000-8010".
 * @param {string | number[] | undefined} spec
 * @param {number} [targetPort]
 * @returns {number[]}
 */
export function parsePortSpec(spec, targetPort) {
  const portSet = new Set();

  if (Array.isArray(spec)) {
    for (const p of spec) {
      validateSinglePort(p);
      portSet.add(Number(p));
    }
  } else if (!spec || String(spec).trim().toLowerCase() === 'top') {
    for (const p of TOP_SECURITY_PORTS) {
      portSet.add(p);
    }
  } else {
    const tokens = String(spec)
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    if (tokens.length === 0) {
      throw new Error('Port specification cannot be empty.');
    }

    for (const token of tokens) {
      if (token.includes('-')) {
        const parts = token.split('-').map((x) => x.trim());
        if (parts.length !== 2 || !/^\d+$/.test(parts[0]) || !/^\d+$/.test(parts[1])) {
          throw new Error(`Invalid port range "${token}".`);
        }
        const start = Number(parts[0]);
        const end = Number(parts[1]);
        validateSinglePort(start);
        validateSinglePort(end);
        if (start > end) {
          throw new Error(`Port range start (${start}) cannot exceed end (${end}).`);
        }
        if (portSet.size + (end - start + 1) > MAX_PORT_COUNT) {
          throw new Error(`Port scan is capped at ${MAX_PORT_COUNT} ports per run.`);
        }
        for (let p = start; p <= end; p++) {
          portSet.add(p);
        }
      } else {
        if (!/^\d+$/.test(token)) {
          throw new Error(`Invalid port "${token}".`);
        }
        const p = Number(token);
        validateSinglePort(p);
        portSet.add(p);
      }
    }
  }

  if (Number.isInteger(targetPort) && targetPort >= 1 && targetPort <= 65535) {
    portSet.add(targetPort);
  }

  if (portSet.size > MAX_PORT_COUNT) {
    throw new Error(`Port scan is capped at ${MAX_PORT_COUNT} ports per run.`);
  }

  return Array.from(portSet).sort((a, b) => a - b);
}

function validateSinglePort(port) {
  const num = Number(port);
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    throw new Error(`Invalid port "${port}". Port must be an integer between 1 and 65535.`);
  }
}
