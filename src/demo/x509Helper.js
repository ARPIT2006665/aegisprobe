import crypto from 'node:crypto';

function encodeLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let temp = len;
  while (temp > 0) {
    bytes.unshift(temp & 0xff);
    temp >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), encodeLength(buf.length), buf]);
}

function derSeq(items) {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items) {
  return derTag(0x31, Buffer.concat(items));
}

function derInt(value) {
  let buf;
  if (Buffer.isBuffer(value)) {
    buf = value;
  } else {
    let n = BigInt(value);
    if (n === 0n) {
      buf = Buffer.from([0x00]);
    } else {
      const hex = n.toString(16);
      buf = Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex');
    }
  }
  if (buf[0] & 0x80) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derTag(0x02, buf);
}

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derOctetString(buf) {
  return derTag(0x04, buf);
}

function derNull() {
  return Buffer.from([0x05, 0x00]);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const encoded = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...encoded);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8(str) {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derTime(date) {
  const y = date.getUTCFullYear();
  const pad = (n) => String(n).padStart(2, '0');
  const rest = `${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  if (y >= 1950 && y <= 2049) {
    return derTag(0x17, Buffer.from(`${String(y).slice(-2)}${rest}`, 'ascii'));
  }
  return derTag(0x18, Buffer.from(`${y}${rest}`, 'ascii'));
}

function derExplicit(tagNum, inner) {
  return derTag(0xa0 | tagNum, inner);
}

function buildName(commonName) {
  // OID 2.5.4.3 = id-at-commonName
  return derSeq([derSet([derSeq([derOid('2.5.4.3'), derUtf8(commonName)])])]);
}

function buildSanExtension(dnsNames, ipAddresses) {
  const generalNames = [];
  for (const dns of dnsNames) {
    generalNames.push(derTag(0x82, Buffer.from(dns, 'ascii')));
  }
  for (const ip of ipAddresses) {
    const octets = Buffer.from(ip.split('.').map(Number));
    generalNames.push(derTag(0x87, octets));
  }
  // OID 2.5.29.17 = id-ce-subjectAltName
  return derSeq([derOid('2.5.29.17'), derOctetString(derSeq(generalNames))]);
}

function toPem(label, derBuffer) {
  const b64 = derBuffer.toString('base64');
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/**
 * Generates an RSA-2048 self-signed X.509 v3 certificate in pure Node.js (no external OpenSSL).
 * @param {{
 *   commonName?: string,
 *   dnsNames?: string[],
 *   ipAddresses?: string[],
 *   notBefore?: Date,
 *   notAfter?: Date,
 *   modulusLength?: number
 * }} [options]
 */
export function generateSelfSignedCert(options = {}) {
  const commonName = options.commonName || 'localhost';
  const dnsNames = options.dnsNames || ['localhost'];
  const ipAddresses = options.ipAddresses || ['127.0.0.1'];
  const notBefore = options.notBefore || new Date(Date.now() - 60 * 60 * 1000);
  const notAfter = options.notAfter || new Date(Date.now() + 90 * 24 * 60 * 60 * 1000);
  const modulusLength = options.modulusLength || 2048;

  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

  const serialBytes = crypto.randomBytes(12);
  serialBytes[0] &= 0x7f; // positive integer

  // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
  const sigAlg = derSeq([derOid('1.2.840.113549.1.1.11'), derNull()]);
  const nameDer = buildName(commonName);
  const extensions = derSeq([buildSanExtension(dnsNames, ipAddresses)]);

  const tbsCertificate = derSeq([
    derExplicit(0, derInt(2)), // v3
    derInt(serialBytes),
    sigAlg,
    nameDer,
    derSeq([derTime(notBefore), derTime(notAfter)]),
    nameDer,
    spkiDer,
    derExplicit(3, extensions),
  ]);

  const signature = crypto.sign('sha256', tbsCertificate, privateKey);
  const certDer = derSeq([tbsCertificate, sigAlg, derBitString(signature)]);

  return {
    cert: toPem('CERTIFICATE', certDer),
    key: privateKeyPem,
  };
}
