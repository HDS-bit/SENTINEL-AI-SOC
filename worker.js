// Cloudflare Worker for CSTD Sentinel AI — Backend TOTP + Static Assets

const TOTP_ISSUER = 'CSTD Sentinel AI';
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const DEFAULT_SIGNING_KEY = 'sentinel-ai-soc-edge-signing-key-2026';

const USERS = {
  sentinel_admin: {
    username: 'Sentinel_Admin',
    passwordEnv: 'SENTINEL_ADMIN_PASS',
    defaultPass: 'CyberSecureAdmin2026!#',
    role: 'SOC_COMMANDER',
    twoFactorEnabled: true,
    defaultSecret: 'SENTINELSOCADMIN26TOTPSECRETAAAA',
  },
  threat_hunter: {
    username: 'Threat_Hunter',
    passwordEnv: 'SENTINEL_HUNTER_PASS',
    defaultPass: 'HunterOps2026!#',
    role: 'THREAT_HUNTER',
    twoFactorEnabled: true,
    defaultSecret: 'SENTINELHUNTER26TOTPSECRETAAAAAA',
  },
  demo_viewer: {
    username: 'Demo_Viewer',
    passwordEnv: null,
    defaultPass: 'DemoViewer2026!',
    role: 'DEMO_VIEWER',
    twoFactorEnabled: false,
    defaultSecret: null,
  },
};

function getPermissions(role) {
  if (role === 'DEMO_VIEWER') {
    return { canMutate: false, canLockdown: false, canManageAuth: false, readOnly: true };
  }
  return { canMutate: true, canLockdown: true, canManageAuth: true, readOnly: false };
}

// --- Base32 (RFC 4648) ---
function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[\s=-]+/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) throw new Error(`Invalid Base32 char: ${clean[i]}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

function generateSecret(byteLength = 20) {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return base32Encode(buf);
}

function formatSecretForDisplay(secret) {
  return String(secret || '').replace(/\s+/g, '').replace(/(.{4})/g, '$1 ').trim();
}

// --- Web Crypto TOTP (RFC 6238) ---
async function generateTOTP(base32Secret, stepOffset = 0, timestampMs = Date.now()) {
  const keyBytes = base32Decode(base32Secret);
  const counter = Math.floor(timestampMs / 1000 / 30) + stepOffset;
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setBigUint64(0, BigInt(counter), false);
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const offset = sig[sig.length - 1] & 0x0f;
  const code =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}

function timingSafeEqualStr(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifyTOTP(base32Secret, token, window = 1) {
  const clean = String(token || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return { valid: false, reason: 'Code must be exactly 6 digits.' };
  for (let offset = -window; offset <= window; offset++) {
    const expected = await generateTOTP(base32Secret, offset);
    if (timingSafeEqualStr(clean, expected)) return { valid: true };
  }
  return { valid: false, reason: 'Invalid 6-digit Google Authenticator code.' };
}

function buildOtpAuthUri({ issuer, account, secret }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const params = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: '6', period: '30' });
  return `otpauth://totp/${label}?${params.toString()}`;
}

// --- Pure-JS QR Code SVG (ISO/IEC 18004, Byte Mode, Level M, V1-V10) ---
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
const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]);
function rsEncode(data, ecCount) {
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
  const res = new Uint8Array(data.length + ecCount);
  res.set(data);
  for (let i = 0; i < data.length; i++) {
    const coef = res[i];
    if (coef !== 0) for (let j = 0; j < poly.length; j++) res[i + j] ^= gfMul(poly[j], coef);
  }
  return res.slice(data.length);
}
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
function generateQrSvg(text, quietZone = 4) {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= 10; v++) {
    if (bytes.length * 8 + 4 + (v <= 9 ? 8 : 16) <= QR_SPECS_M[v].data * 8) {
      version = v;
      break;
    }
  }
  if (!version) throw new Error('Payload too long for QR');
  const spec = QR_SPECS_M[version];
  const bitStream = [];
  const pushBits = (val, len) => { for (let i = len - 1; i >= 0; i--) bitStream.push((val >>> i) & 1); };
  pushBits(0b0100, 4);
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  const maxBits = spec.data * 8;
  pushBits(0, Math.min(4, maxBits - bitStream.length));
  while (bitStream.length % 8 !== 0) bitStream.push(0);
  for (let t = 0; bitStream.length < maxBits; t++) pushBits(t % 2 === 0 ? 0xec : 0x11, 8);
  const dataBytes = new Uint8Array(spec.data);
  for (let i = 0; i < spec.data; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bitStream[i * 8 + j];
    dataBytes[i] = b;
  }
  const dataBlocks = [], ecBlocks = [];
  let offset = 0;
  for (const [count, len] of spec.groups) {
    for (let i = 0; i < count; i++) {
      const blk = dataBytes.slice(offset, offset + len);
      offset += len;
      dataBlocks.push(blk);
      ecBlocks.push(rsEncode(blk, spec.ecPerBlock));
    }
  }
  const codewords = [];
  const maxLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxLen; i++) for (const b of dataBlocks) if (i < b.length) codewords.push(b[i]);
  for (let i = 0; i < spec.ecPerBlock; i++) for (const b of ecBlocks) codewords.push(b[i]);

  const size = version * 4 + 17;
  const base = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));
  const setFunc = (r, c, v) => { if (r >= 0 && r < size && c >= 0 && c < size) { base[r][c] = v ? 1 : 0; isFunc[r][c] = 1; } };
  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
      const r = r0 + dr, c = c0 + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const onSep = dr === -1 || dr === 7 || dc === -1 || dc === 7;
      setFunc(r, c, !onSep && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)));
    }
  };
  drawFinder(0, 0); drawFinder(0, size - 7); drawFinder(size - 7, 0);
  for (let i = 8; i < size - 8; i++) { setFunc(6, i, i % 2 === 0); setFunc(i, 6, i % 2 === 0); }
  setFunc(4 * version + 9, 8, 1);
  for (const r of spec.align) for (const c of spec.align) {
    if ((r <= 8 && c <= 8) || (r <= 8 && c >= size - 9) || (r >= size - 9 && c <= 8)) continue;
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) setFunc(r + dr, c + dc, Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0));
  }
  for (let i = 0; i < 9; i++) if (i !== 6) { isFunc[8][i] = 1; isFunc[i][8] = 1; }
  for (let i = size - 8; i < size; i++) { isFunc[8][i] = 1; isFunc[i][8] = 1; }
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const vBits = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = (vBits >>> i) & 1, a = Math.floor(i / 3), b = size - 11 + (i % 3);
      setFunc(a, b, bit); setFunc(b, a, bit);
    }
  }
  const allBits = [];
  for (const cw of codewords) for (let i = 7; i >= 0; i--) allBits.push((cw >>> i) & 1);
  let bitIdx = 0, up = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = up ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = right - dc;
        if (!isFunc[r][c]) base[r][c] = bitIdx < allBits.length ? allBits[bitIdx++] : 0;
      }
    }
    up = !up;
  }
  const maskFn = [
    (r, c) => (r + c) % 2 === 0, (r) => r % 2 === 0, (_, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0, (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ];
  const writeFormat = (grid, maskId) => {
    const data5 = maskId;
    let rem = data5;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const fmt = ((data5 << 10) | rem) ^ 0x5412;
    for (let i = 0; i < 6; i++) grid[8][i] = (fmt >>> i) & 1;
    grid[8][7] = (fmt >>> 6) & 1; grid[8][8] = (fmt >>> 7) & 1; grid[7][8] = (fmt >>> 8) & 1;
    for (let i = 9; i < 15; i++) grid[14 - i][8] = (fmt >>> i) & 1;
    for (let i = 0; i < 8; i++) grid[size - 1 - i][8] = (fmt >>> i) & 1;
    for (let i = 8; i < 15; i++) grid[8][size - 15 + i] = (fmt >>> i) & 1;
  };
  let bestGrid = null, bestScore = Infinity;
  for (let m = 0; m < 8; m++) {
    const g = base.map((row) => Int8Array.from(row));
    for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (!isFunc[r][c] && maskFn[m](r, c)) g[r][c] ^= 1;
    writeFormat(g, m);
    let penalty = 0;
    for (let r = 0; r < size; r++) {
      let run = 1;
      for (let c = 1; c < size; c++) { if (g[r][c] === g[r][c - 1]) run++; else { if (run >= 5) penalty += 3 + (run - 5); run = 1; } }
      if (run >= 5) penalty += 3 + (run - 5);
    }
    for (let c = 0; c < size; c++) {
      let run = 1;
      for (let r = 1; r < size; r++) { if (g[r][c] === g[r - 1][c]) run++; else { if (run >= 5) penalty += 3 + (run - 5); run = 1; } }
      if (run >= 5) penalty += 3 + (run - 5);
    }
    for (let r = 0; r < size - 1; r++) for (let c = 0; c < size - 1; c++) {
      const v = g[r][c]; if (v === g[r][c + 1] && v === g[r + 1][c] && v === g[r + 1][c + 1]) penalty += 3;
    }
    let dark = 0;
    for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (g[r][c]) dark++;
    penalty += Math.floor(Math.abs((dark * 100) / (size * size) - 50) / 5) * 10;
    if (penalty < bestScore) { bestScore = penalty; bestGrid = g; }
  }
  const total = size + quietZone * 2;
  let pathData = '';
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (bestGrid[r][c] === 1) pathData += `M${c + quietZone},${r + quietZone}h1v1h-1z`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges" role="img" aria-label="Google Authenticator QR Code"><rect width="${total}" height="${total}" fill="#ffffff"/><path d="${pathData}" fill="#000000"/></svg>`;
}

// --- Stateless HMAC-SHA256 Signed Tokens ---
function b64urlEncode(str) {
  return btoa(unescape(encodeURIComponent(str))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(str) {
  const pad = str.replace(/-/g, '+').replace(/_/g, '/');
  return decodeURIComponent(escape(atob(pad)));
}
async function signToken(payload, secretKey) {
  const data = b64urlEncode(JSON.stringify(payload));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secretKey), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data)));
  const sigHex = Array.from(sig).map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${data}.${sigHex}`;
}
async function verifyToken(token, secretKey) {
  try {
    const [data, sigHex] = String(token || '').split('.');
    if (!data || !sigHex) return null;
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secretKey), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const expected = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data)));
    const expectedHex = Array.from(expected).map((b) => b.toString(16).padStart(2, '0')).join('');
    if (!timingSafeEqualStr(sigHex, expectedHex)) return null;
    const parsed = JSON.parse(b64urlDecode(data));
    if (parsed.exp && parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const out = {};
  (req.headers.get('cookie') || '').split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  });
  return out;
}

function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
  });
}

// --- Real Dataset Threat Scanner & Clean Sanitizer ---
const DATASET_THREAT_RULES = [
  { id: 'SQLI', severity: 'CRITICAL', re: /(\bOR\b|\bAND\b)\s+(['"]?\w+['"]?\s*=\s*['"]?\w+['"]?|1\s*=\s*1|true)|\bUNION\b(\s+ALL)?\s+\bSELECT\b|;\s*(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|EXEC)\b|\b(SLEEP|BENCHMARK|WAITFOR\s+DELAY|PG_SLEEP|INFORMATION_SCHEMA|XP_CMDSHELL)\b/i },
  { id: 'XSS', severity: 'HIGH', re: /<\s*script\b|on\w+\s*=|javascript\s*:|<\s*(iframe|object|embed|svg)\b/i },
  { id: 'RCE', severity: 'CRITICAL', re: /(;\s*|\|\s*|&&\s*)(curl|wget|bash|sh|nc|python|powershell|cmd\.exe)\b|\$\([^)]+\)|`[^`]+`/i },
  { id: 'PATH_TRAVERSAL', severity: 'HIGH', re: /(\.\.[\/\\]){2,}|\/etc\/passwd|c:\\windows\\system32/i },
  { id: 'CSV_FORMULA', severity: 'MEDIUM', re: /^[=+\-@\t\r]/ },
  { id: 'CONTROL_CHARS', severity: 'LOW', re: /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/ },
];

function parseCsvRows(text) {
  const rows = [];
  let row = [], cell = '', inQuotes = false;
  const src = String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === '"' && src[i + 1] === '"') { cell += '"'; i++; }
      else if (ch === '"') inQuotes = false;
      else cell += ch;
    } else if (ch === '"') inQuotes = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\n') { row.push(cell); if (row.some((c) => c.trim() !== '')) rows.push(row); row = []; cell = ''; }
    else cell += ch;
  }
  row.push(cell);
  if (row.some((c) => c.trim() !== '')) rows.push(row);
  return rows;
}

function scanAndSanitizeDataset(content, filename = 'dataset.csv') {
  const raw = String(content || '').trim();
  let headers = [], rows = [];
  if (filename.toLowerCase().endsWith('.json') || raw.startsWith('[') || raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw);
      const arr = Array.isArray(parsed) ? parsed : Array.isArray(parsed.rows) ? parsed.rows : [parsed];
      headers = Array.from(new Set(arr.flatMap((o) => (o && typeof o === 'object' ? Object.keys(o) : []))));
      rows = arr.map((o) => headers.map((h) => (o && o[h] !== undefined ? String(o[h]) : '')));
    } catch { /* fallback */ }
  }
  if (headers.length === 0) {
    const all = parseCsvRows(raw);
    if (all.length > 0) { headers = all[0]; rows = all.slice(1); }
  }
  if (headers.length === 0) throw new Error('Dataset is empty or could not be parsed.');

  const findings = [];
  const breakdown = { SQLI: 0, XSS: 0, RCE: 0, PATH_TRAVERSAL: 0, CSV_FORMULA: 0, CONTROL_CHARS: 0 };
  let sanitizedCells = 0;

  const cleanRows = rows.map((row, rIdx) =>
    headers.map((colName, cIdx) => {
      const original = String(row[cIdx] ?? '');
      const matched = DATASET_THREAT_RULES.filter((r) => r.re.test(original));
      if (matched.length === 0) return original;
      const ids = matched.map((m) => m.id);
      ids.forEach((id) => { breakdown[id] = (breakdown[id] || 0) + 1; });
      let clean = original.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
      if (ids.includes('XSS')) clean = clean.replace(/<\s*script[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi, '[REMOVED_SCRIPT]').replace(/<[^>]+>/g, '').replace(/javascript\s*:/gi, '').replace(/on\w+\s*=/gi, 'data-blocked-attr=');
      if (ids.includes('SQLI')) clean = clean.replace(/--/g, '').replace(/;\s*(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|EXEC)\b/gi, ' [BLOCKED_SQL]').replace(/\bUNION\b(\s+ALL)?\s+\bSELECT\b/gi, '[BLOCKED_UNION]');
      if (ids.includes('RCE')) clean = clean.replace(/(;\s*|\|\s*|&&\s*)(curl|wget|bash|sh|nc|python|powershell|cmd\.exe)\b/gi, ' [BLOCKED_CMD]').replace(/\$\([^)]+\)/g, '[BLOCKED_SUBSHELL]').replace(/`[^`]+`/g, '[BLOCKED_BACKTICK]');
      if (ids.includes('PATH_TRAVERSAL')) clean = clean.replace(/(\.\.[\/\\])+/g, '');
      if (/^[=+\-@\t\r]/.test(clean)) clean = `'${clean}`;
      clean = clean.trim();
      if (clean !== original) sanitizedCells++;
      if (findings.length < 100) findings.push({ row: rIdx + 1, column: colName || `col_${cIdx + 1}`, threats: ids, severity: matched[0].severity, original: original.slice(0, 140), sanitized: clean.slice(0, 140) });
      return clean;
    })
  );
  const escCsv = (v) => (/[",\n]/.test(String(v ?? '')) ? `"${String(v ?? '').replace(/"/g, '""')}"` : String(v ?? ''));
  const totalCells = rows.length * headers.length;
  const threatsFound = Object.values(breakdown).reduce((a, b) => a + b, 0);
  const cleanlinessScore = totalCells > 0 ? Math.max(0, Number((((totalCells - sanitizedCells) / totalCells) * 100).toFixed(2))) : 100;
  return {
    filename,
    totalRows: rows.length,
    totalColumns: headers.length,
    totalCells,
    threatsFound,
    sanitizedCells,
    cleanlinessScore,
    breakdown,
    findings,
    headers,
    previewCleanRows: cleanRows.slice(0, 8),
    sanitizedCsv: [headers.map(escCsv).join(','), ...cleanRows.map((r) => r.map(escCsv).join(','))].join('\n'),
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const signingKey = env.SESSION_SIGNING_KEY || DEFAULT_SIGNING_KEY;
    const isHttps = url.protocol === 'https:';
    const cookieFlags = `HttpOnly; SameSite=Lax; Path=/${isHttps ? '; Secure' : ''}`;

    if (url.pathname.startsWith('/api/')) {
      try {
        const cookies = parseCookies(request);
        const body = request.method === 'POST' || request.method === 'DELETE'
          ? await request.json().catch(() => ({}))
          : {};

        const totpOverrides = cookies.sentinel_2fa_state
          ? await verifyToken(cookies.sentinel_2fa_state, signingKey)
          : null;

        const resolveUserTotp = (userKey, userObj) => {
          const ov = totpOverrides && totpOverrides[userKey];
          return {
            twoFactorEnabled: ov && typeof ov.enabled === 'boolean' ? ov.enabled : userObj.twoFactorEnabled,
            totpSecret: ov && ov.secret ? ov.secret : userObj.defaultSecret,
          };
        };

        // 0. Real Dataset Scan & Clean Sanitization
        if (url.pathname === '/api/dataset/scan' && request.method === 'POST') {
          const content = String(body.content || '');
          const filename = String(body.filename || 'dataset.csv').slice(0, 120);
          if (!content.trim()) return jsonResponse({ error: 'Dataset content cannot be empty.' }, 400);
          return jsonResponse(scanAndSanitizeDataset(content, filename));
        }

        // 1. Login
        if (url.pathname === '/api/auth/login' && request.method === 'POST') {
          if (body.demo) {
            const u = USERS.demo_viewer;
            const token = await signToken({ username: u.username, role: u.role, twoFactor: false, exp: Date.now() + 8 * 3600 * 1000 }, signingKey);
            return jsonResponse({
              authenticated: true,
              requires2FA: false,
              user: { name: u.username, role: u.role, twoFactor: false, session: token.slice(0, 14) + '...', permissions: getPermissions(u.role) },
              token,
            }, 200, { 'Set-Cookie': `sentinel_session=${token}; ${cookieFlags}` });
          }

          const key = String(body.username || '').trim().toLowerCase();
          const u = USERS[key];
          const expectedPass = u ? (u.passwordEnv && env[u.passwordEnv]) || u.defaultPass : '';
          if (!u || !timingSafeEqualStr(String(body.password || ''), expectedPass)) {
            return jsonResponse({ error: 'Invalid operator ID or passkey.' }, 401);
          }

          const { twoFactorEnabled } = resolveUserTotp(key, u);
          if (twoFactorEnabled) {
            const challengeId = await signToken({ userKey: key, exp: Date.now() + 5 * 60 * 1000 }, signingKey);
            return jsonResponse({
              authenticated: false,
              requires2FA: true,
              challengeId,
              message: 'Enter the 6-digit TOTP code from Google Authenticator.',
            });
          }

          const token = await signToken({ username: u.username, role: u.role, twoFactor: false, exp: Date.now() + 8 * 3600 * 1000 }, signingKey);
          return jsonResponse({
            authenticated: true,
            requires2FA: false,
            user: { name: u.username, role: u.role, twoFactor: false, session: token.slice(0, 14) + '...', permissions: getPermissions(u.role) },
            token,
          }, 200, { 'Set-Cookie': `sentinel_session=${token}; ${cookieFlags}` });
        }

        // 2. Verify 2FA
        if (url.pathname === '/api/auth/verify-2fa' && request.method === 'POST') {
          const ch = await verifyToken(body.challengeId, signingKey);
          if (!ch || !ch.userKey || !USERS[ch.userKey]) {
            return jsonResponse({ error: '2FA challenge expired. Please sign in again.' }, 401);
          }
          const u = USERS[ch.userKey];
          const { totpSecret } = resolveUserTotp(ch.userKey, u);
          const check = await verifyTOTP(totpSecret, body.code, 1);
          if (!check.valid) {
            return jsonResponse({ error: check.reason }, 401);
          }
          const token = await signToken({ username: u.username, role: u.role, twoFactor: true, exp: Date.now() + 8 * 3600 * 1000 }, signingKey);
          return jsonResponse({
            authenticated: true,
            user: { name: u.username, role: u.role, twoFactor: true, session: token.slice(0, 14) + '...', permissions: getPermissions(u.role) },
            token,
          }, 200, { 'Set-Cookie': `sentinel_session=${token}; ${cookieFlags}` });
        }

        // 3. Session check
        const sessToken = request.headers.get('x-session-token') || cookies.sentinel_session;
        const session = sessToken ? await verifyToken(sessToken, signingKey) : null;

        if (url.pathname === '/api/auth/session' && request.method === 'GET') {
          if (!session) return jsonResponse({ authenticated: false }, 401);
          const key = session.username.toLowerCase();
          const u = USERS[key];
          const twoFactor = u ? resolveUserTotp(key, u).twoFactorEnabled : session.twoFactor;
          return jsonResponse({
            authenticated: true,
            user: { name: session.username, role: session.role, twoFactor, session: sessToken.slice(0, 14) + '...', permissions: getPermissions(session.role) },
          });
        }

        if (url.pathname === '/api/auth/logout' && request.method === 'POST') {
          return jsonResponse({ ok: true }, 200, { 'Set-Cookie': `sentinel_session=; ${cookieFlags}; Max-Age=0` });
        }

        if (!session) return jsonResponse({ error: 'Authentication required.' }, 401);
        const perms = getPermissions(session.role);
        const userKey = session.username.toLowerCase();
        const u = USERS[userKey];

        // 4. 2FA Setup
        if (url.pathname === '/api/auth/2fa/setup' && request.method === 'POST') {
          if (!perms.canManageAuth) return jsonResponse({ error: 'Demo accounts cannot configure Google Authenticator.' }, 403);
          const secret = generateSecret(20);
          const otpauthUri = buildOtpAuthUri({ issuer: TOTP_ISSUER, account: session.username, secret });
          const qrSvg = generateQrSvg(otpauthUri);
          const pendingCookie = await signToken({ userKey, secret, exp: Date.now() + 10 * 60 * 1000 }, signingKey);
          return jsonResponse({
            secret,
            formattedSecret: formatSecretForDisplay(secret),
            otpauthUri,
            qrSvg,
            issuer: TOTP_ISSUER,
            account: session.username,
            algorithm: 'SHA1',
            digits: 6,
            period: 30,
          }, 200, { 'Set-Cookie': `sentinel_pending_2fa=${pendingCookie}; ${cookieFlags}` });
        }

        // 5. 2FA Enable
        if (url.pathname === '/api/auth/2fa/enable' && request.method === 'POST') {
          if (!perms.canManageAuth) return jsonResponse({ error: 'Demo accounts cannot modify 2FA settings.' }, 403);
          const pending = cookies.sentinel_pending_2fa ? await verifyToken(cookies.sentinel_pending_2fa, signingKey) : null;
          const targetSecret = (pending && pending.userKey === userKey && pending.secret) || resolveUserTotp(userKey, u).totpSecret;
          const check = await verifyTOTP(targetSecret, body.code, 1);
          if (!check.valid) return jsonResponse({ error: check.reason }, 401);
          const nextState = { ...(totpOverrides || {}), [userKey]: { enabled: true, secret: targetSecret } };
          const stateCookie = await signToken(nextState, signingKey);
          return jsonResponse({ twoFactor: true, message: 'Google Authenticator 2FA verified and enabled.' }, 200, {
            'Set-Cookie': `sentinel_2fa_state=${stateCookie}; ${cookieFlags}`,
          });
        }

        // 6. 2FA Disable
        if (url.pathname === '/api/auth/2fa/disable' && request.method === 'POST') {
          if (!perms.canManageAuth) return jsonResponse({ error: 'Demo accounts cannot modify 2FA settings.' }, 403);
          const { twoFactorEnabled, totpSecret } = resolveUserTotp(userKey, u);
          if (twoFactorEnabled && totpSecret) {
            const check = await verifyTOTP(totpSecret, body.code, 1);
            if (!check.valid) return jsonResponse({ error: check.reason }, 401);
          }
          const nextState = { ...(totpOverrides || {}), [userKey]: { enabled: false, secret: totpSecret } };
          const stateCookie = await signToken(nextState, signingKey);
          return jsonResponse({ twoFactor: false, message: 'Google Authenticator 2FA disabled.' }, 200, {
            'Set-Cookie': `sentinel_2fa_state=${stateCookie}; ${cookieFlags}`,
          });
        }

        return jsonResponse({ error: 'API endpoint not found.' }, 404);
      } catch (err) {
        return jsonResponse({ error: err.message || 'Bad request' }, 400);
      }
    }

    return env.ASSETS.fetch(request);
  },
};
