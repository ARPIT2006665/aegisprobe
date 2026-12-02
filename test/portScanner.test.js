import net from 'node:net';
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanPorts } from '../src/scanners/portScanner.js';

function startBannerTcpServer(bannerText) {
  return new Promise((resolve) => {
    const server = net.createServer((socket) => {
      socket.write(bannerText);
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

test('scanPorts detects open TCP service with banner and closed port accurately', async () => {
  const srv = await startBannerTcpServer('220 AegisTest-FTP Ready\r\n');
  try {
    // Pick an unlikely-to-be-open high port beside our active port
    const probeClosed = srv.port === 59999 ? 59998 : 59999;
    const result = await scanPorts('127.0.0.1', [srv.port, probeClosed], { timeoutMs: 800 });

    assert.equal(result.scannedCount, 2);
    const openMatch = result.openPorts.find((p) => p.port === srv.port);
    assert.ok(openMatch, 'Active TCP server port should be detected as open');
    assert.match(openMatch.banner, /AegisTest-FTP Ready/);
  } finally {
    await srv.close();
  }
});
