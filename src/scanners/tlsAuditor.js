import net from 'node:net';
import tls from 'node:tls';
import { createFinding } from '../core/scoring.js';

const WEAK_PROTOCOLS = new Set(['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']);
const WEAK_CIPHER_PATTERN = /(RC4|DES|3DES|MD5|NULL|EXPORT|ANON)/i;

/**
 * Connects over TLS to inspect protocol version, cipher suite, certificate chain, and expiration.
 * @param {string} hostname
 * @param {number} [port=443]
 * @param {{ timeoutMs?: number, isLocalhost?: boolean }} [options]
 */
export function auditTls(hostname, port = 443, options = {}) {
  const timeoutMs = options.timeoutMs || 4000;
  const isLocalhost = Boolean(options.isLocalhost);

  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const socket = tls.connect({
      host: hostname,
      port,
      servername: net.isIP(hostname) ? undefined : hostname,
      rejectUnauthorized: false, // aegis-ignore: intentional TLS probe to inspect untrusted/expired certs
    });

    socket.setTimeout(timeoutMs);

    socket.on('timeout', () => {
      socket.destroy();
      finish({
        available: false,
        error: `TLS handshake timed out after ${timeoutMs}ms`,
        findings: [
          createFinding({
            id: 'TLS-HANDSHAKE-TIMEOUT',
            category: 'TLS / SSL',
            title: 'TLS Handshake Timed Out',
            severity: 'INFO',
            description: `Could not complete TLS inspection on ${hostname}:${port} within ${timeoutMs}ms.`,
            evidence: `Timeout on ${hostname}:${port}`,
            remediation: 'Verify TLS listener availability and firewall rules on the target port.',
            location: `${hostname}:${port}`,
          }),
        ],
      });
    });

    socket.on('error', (err) => {
      finish({
        available: false,
        error: err.message,
        findings: [
          createFinding({
            id: 'TLS-HANDSHAKE-FAILED',
            category: 'TLS / SSL',
            title: 'TLS Inspection Unavailable',
            severity: 'INFO',
            description: `Target ${hostname}:${port} did not complete a TLS handshake (${err.code || err.message}).`,
            evidence: err.message,
            remediation: 'Enable HTTPS/TLS on this service if traffic carries credentials or sensitive data.',
            location: `${hostname}:${port}`,
          }),
        ],
      });
    });

    socket.on('secureConnect', () => {
      const protocol = socket.getProtocol() || 'Unknown';
      const cipher = socket.getCipher() || {};
      const cert = socket.getPeerCertificate(true) || {};
      const authorized = socket.authorized;
      const authorizationError = socket.authorizationError || null;

      socket.end();

      const validFromMs = cert.valid_from ? Date.parse(cert.valid_from) : NaN;
      const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
      const now = Date.now();
      const daysRemaining = Number.isFinite(validToMs)
        ? Math.floor((validToMs - now) / 86400000)
        : null;

      const findings = [];

      if (WEAK_PROTOCOLS.has(protocol)) {
        findings.push(
          createFinding({
            id: 'TLS-WEAK-PROTOCOL',
            category: 'TLS / SSL',
            title: `Deprecated TLS Protocol Negotiated (${protocol})`,
            severity: 'HIGH',
            description: `Server negotiated ${protocol}, which is deprecated and vulnerable to downgrade/cryptographic attacks.`,
            evidence: `Protocol: ${protocol} | Cipher: ${cipher.name || 'Unknown'}`,
            remediation: 'Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.',
            cwe: 'CWE-326',
            owasp: 'A02:2021 Cryptographic Failures',
            location: `${hostname}:${port}`,
          }),
        );
      }

      if (cipher.name && WEAK_CIPHER_PATTERN.test(cipher.name)) {
        findings.push(
          createFinding({
            id: 'TLS-WEAK-CIPHER',
            category: 'TLS / SSL',
            title: `Weak TLS Cipher Suite (${cipher.name})`,
            severity: 'HIGH',
            description: `Negotiated cipher suite "${cipher.name}" uses weak or legacy primitives.`,
            evidence: `Cipher: ${cipher.name} (${cipher.version || protocol})`,
            remediation: 'Configure server cipher suites to prefer AEAD ciphers (AES-GCM, ChaCha20-Poly1305) with ECDHE.',
            cwe: 'CWE-327',
            owasp: 'A02:2021 Cryptographic Failures',
            location: `${hostname}:${port}`,
          }),
        );
      }

      let isExpired = false;
      if (Number.isFinite(validFromMs) && validFromMs > now) {
        findings.push(
          createFinding({
            id: 'TLS-CERT-NOT-YET-VALID',
            category: 'TLS / SSL',
            title: 'TLS Certificate Not Yet Valid',
            severity: 'HIGH',
            description: `Certificate validity starts in the future (${cert.valid_from}).`,
            evidence: `valid_from: ${cert.valid_from}`,
            remediation: 'Check server system clock and certificate validity dates.',
            cwe: 'CWE-295',
            owasp: 'A02:2021 Cryptographic Failures',
            location: `${hostname}:${port}`,
          }),
        );
      }

      if (daysRemaining !== null) {
        if (daysRemaining < 0) {
          isExpired = true;
          findings.push(
            createFinding({
              id: 'TLS-CERT-EXPIRED',
              category: 'TLS / SSL',
              title: 'TLS Certificate Expired',
              severity: 'CRITICAL',
              description: `Certificate expired ${Math.abs(daysRemaining)} day(s) ago (${cert.valid_to}).`,
              evidence: `Subject: ${cert.subject?.CN || 'N/A'} | Expired: ${cert.valid_to}`,
              remediation: 'Renew and deploy a valid TLS certificate immediately (e.g., via ACME / Let\'s Encrypt).',
              cwe: 'CWE-298',
              owasp: 'A02:2021 Cryptographic Failures',
              location: `${hostname}:${port}`,
            }),
          );
        } else if (daysRemaining <= 14) {
          findings.push(
            createFinding({
              id: 'TLS-CERT-EXPIRING-SOON',
              category: 'TLS / SSL',
              title: `TLS Certificate Expiring in ${daysRemaining} Day(s)`,
              severity: 'HIGH',
              description: `Certificate expires on ${cert.valid_to} (${daysRemaining} days left).`,
              evidence: `valid_to: ${cert.valid_to}`,
              remediation: 'Renew the certificate and enable automated renewal.',
              cwe: 'CWE-298',
              owasp: 'A02:2021 Cryptographic Failures',
              location: `${hostname}:${port}`,
            }),
          );
        } else if (daysRemaining <= 30) {
          findings.push(
            createFinding({
              id: 'TLS-CERT-RENEWAL-DUE',
              category: 'TLS / SSL',
              title: `TLS Certificate Renewal Due (${daysRemaining} Days Left)`,
              severity: 'MEDIUM',
              description: `Certificate expires on ${cert.valid_to}.`,
              evidence: `valid_to: ${cert.valid_to}`,
              remediation: 'Schedule certificate renewal before expiration.',
              cwe: 'CWE-298',
              owasp: 'A02:2021 Cryptographic Failures',
              location: `${hostname}:${port}`,
            }),
          );
        }
      }

      if (cert.bits && cert.bits < 2048) {
        findings.push(
          createFinding({
            id: 'TLS-WEAK-KEY-LENGTH',
            category: 'TLS / SSL',
            title: `Weak Certificate Public Key Size (${cert.bits}-bit)`,
            severity: 'HIGH',
            description: `Certificate uses a ${cert.bits}-bit key, below the 2048-bit minimum baseline.`,
            evidence: `Key bits: ${cert.bits}`,
            remediation: 'Reissue certificate with at least 2048-bit RSA or 256-bit ECDSA (P-256).',
            cwe: 'CWE-326',
            owasp: 'A02:2021 Cryptographic Failures',
            location: `${hostname}:${port}`,
          }),
        );
      }

      if (!authorized && authorizationError && !isExpired) {
        const authErrStr = String(authorizationError);
        const isSelfSigned =
          authErrStr.includes('SELF_SIGNED') || authErrStr.includes('DEPTH_ZERO_SELF_SIGNED_CERT');
        const isMismatch =
          authErrStr.includes('ALTNAME_INVALID') || authErrStr.includes('HOSTNAME_MISMATCH');

        if (isMismatch) {
          findings.push(
            createFinding({
              id: 'TLS-HOSTNAME-MISMATCH',
              category: 'TLS / SSL',
              title: 'TLS Certificate Hostname Mismatch',
              severity: 'HIGH',
              description: `Certificate SAN/CN does not match "${hostname}".`,
              evidence: `Authorization error: ${authErrStr} | SAN: ${cert.subjectaltname || 'None'}`,
              remediation: 'Issue a certificate containing the exact target domain/IP in Subject Alternative Names (SAN).',
              cwe: 'CWE-297',
              owasp: 'A02:2021 Cryptographic Failures',
              location: `${hostname}:${port}`,
            }),
          );
        } else {
          findings.push(
            createFinding({
              id: isSelfSigned ? 'TLS-SELF-SIGNED-CERT' : 'TLS-UNTRUSTED-CHAIN',
              category: 'TLS / SSL',
              title: isSelfSigned ? 'Self-Signed TLS Certificate Detected' : 'Untrusted TLS Certificate Chain',
              severity: isSelfSigned && isLocalhost ? 'LOW' : 'HIGH',
              description: isSelfSigned
                ? 'Server presented a self-signed certificate not trusted by the system CA store.'
                : `TLS certificate chain validation failed (${authErrStr}).`,
              evidence: `Error: ${authErrStr} | Issuer: ${cert.issuer?.CN || 'Unknown'}`,
              remediation: 'Use a certificate issued by a publicly trusted Certificate Authority (e.g., Let\'s Encrypt) in production.',
              cwe: 'CWE-295',
              owasp: 'A02:2021 Cryptographic Failures',
              location: `${hostname}:${port}`,
            }),
          );
        }
      }

      finish({
        available: true,
        protocol,
        cipher: cipher.name || null,
        authorized,
        authorizationError,
        certificate: {
          subject: cert.subject?.CN || null,
          issuer: cert.issuer?.CN || null,
          subjectAltName: cert.subjectaltname || null,
          validFrom: cert.valid_from || null,
          validTo: cert.valid_to || null,
          daysRemaining,
          bits: cert.bits || null,
          fingerprint256: cert.fingerprint256 || null,
          serialNumber: cert.serialNumber || null,
        },
        findings,
      });
    });
  });
}
