const crypto = require('crypto');

// --- RFC 4648 Base32 ---
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(str) {
  const clean = String(str || '')
    .toUpperCase()
    .replace(/[\s=-]+/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: ${clean[i]}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function isValidBase32(str) {
  const clean = String(str || '')
    .toUpperCase()
    .replace(/[\s=]+/g, '');
  return clean.length >= 16 && /^[A-Z2-7]+$/.test(clean);
}

function generateSecret(byteLength = 20) {
  return base32Encode(crypto.randomBytes(byteLength));
}

function formatSecretForDisplay(secret) {
  return String(secret || '')
    .replace(/\s+/g, '')
    .replace(/(.{4})/g, '$1 ')
    .trim();
}

// --- RFC 6238 TOTP (SHA-1, 30s period, 6 digits) ---
function getTimeStep(timestampMs = Date.now(), period = 30) {
  return Math.floor(timestampMs / 1000 / period);
}

function generateTOTP(base32Secret, stepOffset = 0, timestampMs = Date.now()) {
  const key = base32Decode(base32Secret);
  const counter = getTimeStep(timestampMs, 30) + stepOffset;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}

function verifyTOTP(base32Secret, token, options = {}) {
  const { window = 1, lastUsedStep = null, timestampMs = Date.now() } = options;
  const clean = String(token || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) {
    return { valid: false, step: null, reason: 'Code must be exactly 6 digits.' };
  }
  const currentStep = getTimeStep(timestampMs, 30);
  for (let offset = -window; offset <= window; offset++) {
    const candidateStep = currentStep + offset;
    const expected = generateTOTP(base32Secret, offset, timestampMs);
    if (crypto.timingSafeEqual(Buffer.from(clean), Buffer.from(expected))) {
      if (lastUsedStep !== null && candidateStep <= lastUsedStep) {
        return {
          valid: false,
          step: candidateStep,
          reason: 'This 6-digit code was already used. Wait for the next code in Google Authenticator.',
        };
      }
      return { valid: true, step: candidateStep };
    }
  }
  return { valid: false, step: null, reason: 'Invalid 6-digit Google Authenticator code.' };
}

function buildOtpAuthUri({ issuer, account, secret }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

// --- Pure-JS QR Code Generator (ISO/IEC 18004, Byte Mode, ECC Level M, Versions 1-10) ---
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(ecCount) {
  let poly = [1];
  for (let i = 0; i < ecCount; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsEncode(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const res = new Uint8Array(data.length + ecCount);
  res.set(data);
  for (let i = 0; i < data.length; i++) {
    const coef = res[i];
    if (coef !== 0) {
      for (let j = 0; j < gen.length; j++) {
        res[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return res.slice(data.length);
}

// Level M (00) specs for Versions 1..10: [totalDataBytes, ecBytesPerBlock, [[groupCount, dataBytesPerBlock], ...], alignmentCoords]
const QR_SPECS_M = {
  1: { data: 16, ecPerBlock: 10, groups: [[1, 16]], align: [] },
  2: { data: 28, ecPerBlock: 16, groups: [[1, 28]], align: [6, 18] },
  3: { data: 44, ecPerBlock: 26, groups: [[1, 44]], align: [6, 22] },
  4: { data: 64, ecPerBlock: 18, groups: [[2, 32]], align: [6, 26] },
  5: { data: 86, ecPerBlock: 24, groups: [[2, 43]], align: [6, 30] },
  6: { data: 108, ecPerBlock: 16, groups: [[4, 27]], align: [6, 34] },
  7: { data: 124, ecPerBlock: 18, groups: [[4, 31]], align: [6, 22, 38] },
  8: { data: 154, ecPerBlock: 22, groups: [[2, 38], [2, 39]], align: [6, 24, 42] },
  9: { data: 182, ecPerBlock: 22, groups: [[3, 36], [2, 37]], align: [6, 26, 46] },
  10: { data: 216, ecPerBlock: 26, groups: [[4, 43], [1, 44]], align: [6, 28, 50] },
};

function encodeQrMatrix(text) {
  const bytes = Buffer.from(text, 'utf8');
  let version = 0;
  for (let v = 1; v <= 10; v++) {
    const countBits = v <= 9 ? 8 : 16;
    const overheadBits = 4 + countBits;
    if (bytes.length * 8 + overheadBits <= QR_SPECS_M[v].data * 8) {
      version = v;
      break;
    }
  }
  if (!version) {
    throw new Error('Payload too long for QR Versions 1-10');
  }

  const spec = QR_SPECS_M[version];
  const bitStream = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bitStream.push((val >>> i) & 1);
  };

  // Mode: Byte (0100)
  pushBits(0b0100, 4);
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);

  const maxBits = spec.data * 8;
  const termLen = Math.min(4, maxBits - bitStream.length);
  pushBits(0, termLen);
  while (bitStream.length % 8 !== 0) bitStream.push(0);

  let padToggle = 0;
  while (bitStream.length < maxBits) {
    pushBits(padToggle % 2 === 0 ? 0xec : 0x11, 8);
    padToggle++;
  }

  const dataBytes = new Uint8Array(spec.data);
  for (let i = 0; i < spec.data; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bitStream[i * 8 + j];
    dataBytes[i] = b;
  }

  // Split into blocks & compute ECC
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (const [count, len] of spec.groups) {
    for (let i = 0; i < count; i++) {
      const block = dataBytes.slice(offset, offset + len);
      offset += len;
      dataBlocks.push(block);
      ecBlocks.push(rsEncode(block, spec.ecPerBlock));
    }
  }

  // Interleave codewords
  const codewords = [];
  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxDataLen; i++) {
    for (const b of dataBlocks) if (i < b.length) codewords.push(b[i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const b of ecBlocks) codewords.push(b[i]);
  }

  const size = version * 4 + 17;
  const createGrid = () => Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  const base = createGrid();
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

  const setFunc = (r, c, v) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      base[r][c] = v ? 1 : 0;
      isFunc[r][c] = 1;
    }
  };

  // Finder patterns + separators
  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inInner = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        const onSep = dr === -1 || dr === 7 || dc === -1 || dc === 7;
        setFunc(r, c, !onSep && (inOuter || inInner));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Dark module
  setFunc(4 * version + 9, 8, 1);

  // Alignment patterns
  const coords = spec.align;
  for (const r of coords) {
    for (const c of coords) {
      if ((r <= 8 && c <= 8) || (r <= 8 && c >= size - 9) || (r >= size - 9 && c <= 8)) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          setFunc(r + dr, c + dc, dark);
        }
      }
    }
  }

  // Reserve format info
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      isFunc[8][i] = 1;
      isFunc[i][8] = 1;
    }
  }
  for (let i = size - 8; i < size; i++) {
    isFunc[8][i] = 1;
    isFunc[i][8] = 1;
  }

  // Version info (versions >= 7)
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const vBits = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = (vBits >>> i) & 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  // Place data bits in zig-zag
  const allBits = [];
  for (const cw of codewords) {
    for (let i = 7; i >= 0; i--) allBits.push((cw >>> i) & 1);
  }
  let bitIdx = 0;
  let up = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = up ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = right - dc;
        if (!isFunc[r][c]) {
          base[r][c] = bitIdx < allBits.length ? allBits[bitIdx++] : 0;
        }
      }
    }
    up = !up;
  }

  const maskFn = [
    (r, c) => (r + c) % 2 === 0,
    (r) => r % 2 === 0,
    (_, c) => c % 3 === 0,
    (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
    (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
    (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ];

  const writeFormat = (grid, maskId) => {
    // ECC Level M = 00
    const data5 = (0b00 << 3) | maskId;
    let rem = data5;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const fmt = ((data5 << 10) | rem) ^ 0x5412;
    for (let i = 0; i < 6; i++) grid[8][i] = (fmt >>> i) & 1;
    grid[8][7] = (fmt >>> 6) & 1;
    grid[8][8] = (fmt >>> 7) & 1;
    grid[7][8] = (fmt >>> 8) & 1;
    for (let i = 9; i < 15; i++) grid[14 - i][8] = (fmt >>> i) & 1;

    for (let i = 0; i < 8; i++) grid[size - 1 - i][8] = (fmt >>> i) & 1;
    for (let i = 8; i < 15; i++) grid[8][size - 15 + i] = (fmt >>> i) & 1;
  };

  const scoreGrid = (g) => {
    let penalty = 0;
    // Rule 1: 5+ consecutive same-color modules
    for (let r = 0; r < size; r++) {
      let run = 1;
      for (let c = 1; c < size; c++) {
        if (g[r][c] === g[r][c - 1]) run++;
        else {
          if (run >= 5) penalty += 3 + (run - 5);
          run = 1;
        }
      }
      if (run >= 5) penalty += 3 + (run - 5);
    }
    for (let c = 0; c < size; c++) {
      let run = 1;
      for (let r = 1; r < size; r++) {
        if (g[r][c] === g[r - 1][c]) run++;
        else {
          if (run >= 5) penalty += 3 + (run - 5);
          run = 1;
        }
      }
      if (run >= 5) penalty += 3 + (run - 5);
    }
    // Rule 2: 2x2 blocks
    for (let r = 0; r < size - 1; r++) {
      for (let c = 0; c < size - 1; c++) {
        const v = g[r][c];
        if (v === g[r][c + 1] && v === g[r + 1][c] && v === g[r + 1][c + 1]) penalty += 3;
      }
    }
    // Rule 4: dark ratio
    let dark = 0;
    for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (g[r][c]) dark++;
    const pct = (dark * 100) / (size * size);
    penalty += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return penalty;
  };

  let bestGrid = null;
  let bestScore = Infinity;
  for (let m = 0; m < 8; m++) {
    const g = base.map((row) => Int8Array.from(row));
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r][c] && maskFn[m](r, c)) g[r][c] ^= 1;
      }
    }
    writeFormat(g, m);
    const s = scoreGrid(g);
    if (s < bestScore) {
      bestScore = s;
      bestGrid = g;
    }
  }

  return bestGrid;
}

function generateQrSvg(text, quietZone = 4) {
  const matrix = encodeQrMatrix(text);
  const size = matrix.length;
  const total = size + quietZone * 2;
  let pathData = '';
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (matrix[r][c] === 1) {
        pathData += `M${c + quietZone},${r + quietZone}h1v1h-1z`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges" role="img" aria-label="Google Authenticator QR Code"><rect width="${total}" height="${total}" fill="#ffffff"/><path d="${pathData}" fill="#000000"/></svg>`;
}

module.exports = {
  base32Encode,
  base32Decode,
  isValidBase32,
  generateSecret,
  formatSecretForDisplay,
  getTimeStep,
  generateTOTP,
  verifyTOTP,
  buildOtpAuthUri,
  generateQrSvg,
};
