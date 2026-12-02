import tls from 'node:tls';
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateSelfSignedCert } from '../src/demo/x509Helper.js';
import { auditTls } from '../src/scanners/tlsAuditor.js';

function startTlsServer(certPair) {
  return new Promise((resolve) => {
    const server = tls.createServer({ key: certPair.key, cert: certPair.cert }, (socket) => {
      socket.end();
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

test('auditTls inspects real TLS server certificate metadata and self-signed status', async () => {
  const certPair = generateSelfSignedCert({
    commonName: 'aegis-local.test',
    dnsNames: ['localhost', 'aegis-local.test'],
    ipAddresses: ['127.0.0.1'],
  });
  const srv = await startTlsServer(certPair);

  try {
    const audit = await auditTls('127.0.0.1', srv.port, { isLocalhost: true });
    assert.equal(audit.available, true);
    assert.match(audit.protocol, /^TLSv1\.[23]$/);
    assert.equal(audit.certificate.subject, 'aegis-local.test');
    assert.ok(audit.certificate.daysRemaining >= 80);
    assert.ok(audit.findings.some((f) => f.id === 'TLS-SELF-SIGNED-CERT'));
  } finally {
    await srv.close();
  }
});

test('auditTls flags expired X.509 certificate as CRITICAL', async () => {
  const expiredCert = generateSelfSignedCert({
    commonName: 'expired.test',
    notBefore: new Date(Date.now() - 40 * 86400000),
    notAfter: new Date(Date.now() - 5 * 86400000),
  });
  const srv = await startTlsServer(expiredCert);

  try {
    const audit = await auditTls('127.0.0.1', srv.port, { isLocalhost: false });
    assert.equal(audit.available, true);
    assert.ok(audit.certificate.daysRemaining < 0);
    const expiredFinding = audit.findings.find((f) => f.id === 'TLS-CERT-EXPIRED');
    assert.ok(expiredFinding, 'Should report TLS-CERT-EXPIRED');
    assert.equal(expiredFinding.severity, 'CRITICAL');
  } finally {
    await srv.close();
  }
});
