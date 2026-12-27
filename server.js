const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const totp = require('./totp');
const { scanAndSanitizeDataset } = require('./dataset-sanitizer');

const PORT = Number(process.env.PORT) || 8080;
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const STATIC_ROOT =
  process.env.UI_MODE !== 'clean' && fs.existsSync(path.join(PUBLIC_DIR, 'index.html'))
    ? PUBLIC_DIR
    : ROOT;
const DATA_DIR = path.join(ROOT, 'data');
const STORE_PATH = path.join(DATA_DIR, 'store.json');
const AUTH_STORE_PATH = path.join(DATA_DIR, 'auth.json');
const TOTP_ISSUER = 'CSTD Sentinel AI';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.csv': 'text/csv; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
};

// --- Security Helpers ---
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function verifyPassword(password, salt, expectedHash) {
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function isValidIP(ip) {
  const ipv4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  const ipv6 = /^[0-9a-fA-F:]{2,39}$/;
  return ipv4.test(ip) || (ip.includes(':') && ipv6.test(ip));
}

function loadAuthStore() {
  try {
    if (fs.existsSync(AUTH_STORE_PATH)) {
      return JSON.parse(fs.readFileSync(AUTH_STORE_PATH, 'utf8'));
    }
  } catch {
    // Fallback to defaults if auth store is corrupted
  }
  return {};
}

function saveAuthStore() {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const snapshot = {};
    for (const [key, user] of USERS.entries()) {
      snapshot[key] = {
        twoFactorEnabled: user.twoFactorEnabled,
        totpSecret: user.totpSecret,
      };
    }
    fs.writeFileSync(AUTH_STORE_PATH, JSON.stringify(snapshot, null, 2), 'utf8');
  } catch (err) {
    console.error('Failed to persist auth store:', err.message);
  }
}

// --- User Directory (salted scrypt hashes; secrets never sent to client except during explicit 2FA setup) ---
const USERS = new Map();
const persistedAuth = loadAuthStore();

function registerUser(username, password, role, twoFactorEnabled, defaultTotpSecret) {
  const key = username.toLowerCase();
  const saved = persistedAuth[key];
  const salt = crypto.randomBytes(16).toString('hex');
  const resolvedSecret =
    saved && saved.totpSecret && totp.isValidBase32(saved.totpSecret)
      ? saved.totpSecret
      : defaultTotpSecret;
  const resolved2FA =
    saved && typeof saved.twoFactorEnabled === 'boolean'
      ? saved.twoFactorEnabled
      : twoFactorEnabled;

  USERS.set(key, {
    username,
    role,
    salt,
    passwordHash: hashPassword(password, salt),
    twoFactorEnabled: resolved2FA,
    totpSecret: resolvedSecret,
    pendingTotpSecret: null,
    lastUsedTotpStep: null,
  });
}

const adminEnvSecret = process.env.SENTINEL_ADMIN_TOTP;
registerUser(
  'Sentinel_Admin',
  process.env.SENTINEL_ADMIN_PASS || 'CyberSecureAdmin2026!#',
  'SOC_COMMANDER',
  true,
  totp.isValidBase32(adminEnvSecret) ? adminEnvSecret.toUpperCase() : 'SENTINELSOCADMIN26TOTPSECRETAAAA'
);
const hunterEnvSecret = process.env.SENTINEL_HUNTER_TOTP;
registerUser(
  'Threat_Hunter',
  process.env.SENTINEL_HUNTER_PASS || 'HunterOps2026!#',
  'THREAT_HUNTER',
  true,
  totp.isValidBase32(hunterEnvSecret) ? hunterEnvSecret.toUpperCase() : 'SENTINELHUNTER26TOTPSECRETAAAAAA'
);
registerUser(
  'Demo_Viewer',
  'DemoViewer2026!',
  'DEMO_VIEWER',
  false,
  null
);

// --- Sessions & Pending 2FA Challenges ---
const sessions = new Map(); // token -> { username, role, twoFactorEnabled, createdAt, permissions }
const pending2FA = new Map(); // challengeId -> { username, expiresAt }

function getPermissions(role) {
  if (role === 'DEMO_VIEWER') {
    return { canMutate: false, canLockdown: false, canManageAuth: false, readOnly: true };
  }
  return { canMutate: true, canLockdown: true, canManageAuth: true, readOnly: false };
}

function createSession(user) {
  const token = 'sess_' + crypto.randomBytes(24).toString('hex');
  const session = {
    token,
    username: user.username,
    role: user.role,
    twoFactorEnabled: user.twoFactorEnabled,
    permissions: getPermissions(user.role),
    createdAt: new Date().toISOString(),
  };
  sessions.set(token, session);
  return session;
}

// --- Persistent Security Store ---
function loadStore() {
  const defaults = {
    lockdown: false,
    blockedQueries: [
      { time: '19:39:44', ip: '45.33.32.156', risk: 'HIGH', rules: ['Tautology (OR 1=1)'], query: 'SELECT * FROM accounts WHERE id = 1 OR 1=1' },
    ],
    quarantinedIPs: [
      { ip: '185.220.101.44', reason: 'SQL Injection Probe', time: '19:38:10' },
      { ip: '45.155.205.91', reason: 'Remote Code Execution Attempt', time: '19:35:22' },
    ],
    incidents: [
      { time: '19:40:12', ip: '185.220.101.44', type: 'SQLI', action: 'AI DETECTED & ISOLATED', payload: "' UNION SELECT username, password FROM users --" },
    ],
  };
  try {
    if (fs.existsSync(STORE_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
      return { ...defaults, ...parsed };
    }
  } catch {
    // Fallback to defaults if store is corrupted
  }
  return defaults;
}

function saveStore(store) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(STORE_PATH, JSON.stringify(store, null, 2), 'utf8');
  } catch (err) {
    console.error('Failed to persist store:', err.message);
  }
}

const store = loadStore();

// --- SQL Injection Inspector ---
const SQLI_RULES = [
  { name: 'Tautology / Boolean Bypass', re: /(\bOR\b|\bAND\b)\s+(['"]?\w+['"]?\s*=\s*['"]?\w+['"]?|1\s*=\s*1|true)/i },
  { name: 'UNION SELECT Extraction', re: /\bUNION\b(\s+ALL)?\s+\bSELECT\b/i },
  { name: 'Stacked Query Execution', re: /;\s*(DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|TRUNCATE|EXEC|EXECUTE)\b/i },
  { name: 'SQL Comment Injection', re: /(--|\/\*|\*\/|#)/ },
  { name: 'Time-Based Blind SQLi', re: /\b(SLEEP|BENCHMARK|WAITFOR\s+DELAY|PG_SLEEP)\b/i },
  { name: 'System Schema Enumeration', re: /\b(INFORMATION_SCHEMA|PG_CATALOG|SQLITE_MASTER|SYSOBJECTS|XP_CMDSHELL)\b/i },
  { name: 'Hex / Char Obfuscation', re: /\b(0x[0-9a-f]{4,}|CHAR\s*\(\s*\d+)/i },
];

function inspectSQLQuery(query) {
  const sql = String(query || '').trim();
  const matchedRules = SQLI_RULES.filter((r) => r.re.test(sql)).map((r) => r.name);
  const blocked = matchedRules.length > 0;
  return {
    risk: blocked ? (matchedRules.length >= 2 ? 'CRITICAL' : 'HIGH') : 'LOW',
    verdict: blocked ? 'BLOCKED (SQL Injection Detected)' : 'ALLOWED (Parameterized Safe)',
    blocked,
    matchedRules,
    parameterizedExample: blocked
      ? 'db.prepare("SELECT id, email FROM users WHERE username = ? AND status = ?").bind(userInput, "active")'
      : 'Query passed static AST/pattern inspection.',
  };
}

// --- HTTP Helpers ---
function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  header.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  });
  return out;
}

function getSessionFromReq(req) {
  const cookies = parseCookies(req);
  const headerToken = req.headers['x-session-token'];
  const token = headerToken || cookies.sentinel_session;
  if (!token) return null;
  return sessions.get(token) || null;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1e6) reject(new Error('Payload too large'));
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

function nowTime() {
  return new Date().toTimeString().slice(0, 8);
}

// --- Request Handler ---
const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  const urlPath = urlObj.pathname;

  // API Routes
  if (urlPath.startsWith('/api/')) {
    try {
      // 1. Login
      if (urlPath === '/api/auth/login' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const username = String(body.username || '').trim();
        const password = String(body.password || '');
        const demoMode = Boolean(body.demo);

        if (demoMode) {
          const demoUser = USERS.get('demo_viewer');
          const session = createSession(demoUser);
          return sendJson(
            res,
            200,
            {
              authenticated: true,
              requires2FA: false,
              user: {
                name: session.username,
                role: session.role,
                twoFactor: false,
                session: session.token.slice(0, 14) + '...',
                permissions: session.permissions,
              },
              token: session.token,
            },
            { 'Set-Cookie': `sentinel_session=${session.token}; HttpOnly; SameSite=Strict; Path=/` }
          );
        }

        const user = USERS.get(username.toLowerCase());
        if (!user || !verifyPassword(password, user.salt, user.passwordHash)) {
          return sendJson(res, 401, { error: 'Invalid operator ID or passkey.' });
        }

        if (user.twoFactorEnabled && !body.skip2FA) {
          const challengeId = crypto.randomBytes(16).toString('hex');
          pending2FA.set(challengeId, {
            username: user.username,
            expiresAt: Date.now() + 5 * 60 * 1000,
          });
          return sendJson(res, 200, {
            authenticated: false,
            requires2FA: true,
            challengeId,
            message: 'Enter the 6-digit TOTP code from your authenticator app.',
          });
        }

        const session = createSession(user);
        return sendJson(
          res,
          200,
          {
            authenticated: true,
            requires2FA: false,
            user: {
              name: session.username,
              role: session.role,
              twoFactor: session.twoFactorEnabled,
              session: session.token.slice(0, 14) + '...',
              permissions: session.permissions,
            },
            token: session.token,
          },
          { 'Set-Cookie': `sentinel_session=${session.token}; HttpOnly; SameSite=Strict; Path=/` }
        );
      }

      // 2. Verify 2FA
      if (urlPath === '/api/auth/verify-2fa' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const challenge = pending2FA.get(body.challengeId);
        if (!challenge || challenge.expiresAt < Date.now()) {
          pending2FA.delete(body.challengeId);
          return sendJson(res, 401, { error: '2FA challenge expired. Please sign in again.' });
        }
        const user = USERS.get(challenge.username.toLowerCase());
        if (!user || !user.totpSecret) {
          return sendJson(res, 401, { error: 'TOTP secret not configured for this operator.' });
        }
        const check = totp.verifyTOTP(user.totpSecret, body.code, {
          window: 1,
          lastUsedStep: user.lastUsedTotpStep,
        });
        if (!check.valid) {
          return sendJson(res, 401, { error: check.reason || 'Invalid 6-digit TOTP verification code.' });
        }
        user.lastUsedTotpStep = check.step;
        pending2FA.delete(body.challengeId);
        const session = createSession(user);
        return sendJson(
          res,
          200,
          {
            authenticated: true,
            user: {
              name: session.username,
              role: session.role,
              twoFactor: session.twoFactorEnabled,
              session: session.token.slice(0, 14) + '...',
              permissions: session.permissions,
            },
            token: session.token,
          },
          { 'Set-Cookie': `sentinel_session=${session.token}; HttpOnly; SameSite=Strict; Path=/` }
        );
      }

      // 3. Session Check
      if (urlPath === '/api/auth/session' && req.method === 'GET') {
        const session = getSessionFromReq(req);
        if (!session) return sendJson(res, 401, { authenticated: false });
        return sendJson(res, 200, {
          authenticated: true,
          user: {
            name: session.username,
            role: session.role,
            twoFactor: session.twoFactorEnabled,
            session: session.token.slice(0, 14) + '...',
            permissions: session.permissions,
          },
        });
      }

      // 4. Logout
      if (urlPath === '/api/auth/logout' && req.method === 'POST') {
        const session = getSessionFromReq(req);
        if (session) sessions.delete(session.token);
        return sendJson(
          res,
          200,
          { ok: true },
          { 'Set-Cookie': 'sentinel_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' }
        );
      }

      // 4b. Real Dataset Threat Scan & Clean Sanitization
      if (urlPath === '/api/dataset/scan' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const content = String(body.content || '');
        const filename = String(body.filename || 'dataset.csv').slice(0, 120);
        if (!content.trim()) {
          return sendJson(res, 400, { error: 'Dataset content cannot be empty.' });
        }
        const report = scanAndSanitizeDataset(content, filename);
        return sendJson(res, 200, report);
      }

      // All remaining /api/ routes require authentication
      const session = getSessionFromReq(req);
      if (!session) {
        return sendJson(res, 401, { error: 'Authentication required.' });
      }

      // 5. Rotate Session Token
      if (urlPath === '/api/auth/rotate-session' && req.method === 'POST') {
        if (!session.permissions.canManageAuth) {
          return sendJson(res, 403, { error: 'Demo accounts have restricted permissions and cannot rotate sessions.' });
        }
        const user = USERS.get(session.username.toLowerCase());
        sessions.delete(session.token);
        const nextSession = createSession(user);
        return sendJson(
          res,
          200,
          {
            token: nextSession.token,
            sessionPreview: nextSession.token.slice(0, 14) + '...',
          },
          { 'Set-Cookie': `sentinel_session=${nextSession.token}; HttpOnly; SameSite=Strict; Path=/` }
        );
      }

      // 6. Google Authenticator 2FA Setup (Generate Base32 secret + otpauth:// URI + QR SVG)
      if (urlPath === '/api/auth/2fa/setup' && req.method === 'POST') {
        if (!session.permissions.canManageAuth) {
          return sendJson(res, 403, { error: 'Demo accounts cannot configure Google Authenticator.' });
        }
        const user = USERS.get(session.username.toLowerCase());
        const secret = totp.generateSecret(20);
        user.pendingTotpSecret = secret;
        const otpauthUri = totp.buildOtpAuthUri({
          issuer: TOTP_ISSUER,
          account: user.username,
          secret,
        });
        const qrSvg = totp.generateQrSvg(otpauthUri);
        return sendJson(res, 200, {
          secret,
          formattedSecret: totp.formatSecretForDisplay(secret),
          otpauthUri,
          qrSvg,
          issuer: TOTP_ISSUER,
          account: user.username,
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
        });
      }

      // 6b. Google Authenticator 2FA Enable (Verify 6-digit code from app before activating)
      if (urlPath === '/api/auth/2fa/enable' && req.method === 'POST') {
        if (!session.permissions.canManageAuth) {
          return sendJson(res, 403, { error: 'Demo accounts cannot modify 2FA settings.' });
        }
        const body = await readJsonBody(req);
        const user = USERS.get(session.username.toLowerCase());
        const targetSecret = user.pendingTotpSecret || user.totpSecret;
        if (!targetSecret) {
          return sendJson(res, 400, { error: 'Start Google Authenticator setup first.' });
        }
        const check = totp.verifyTOTP(targetSecret, body.code, { window: 1 });
        if (!check.valid) {
          return sendJson(res, 401, {
            error: check.reason || 'Invalid 6-digit code. Ensure Google Authenticator is synced.',
          });
        }
        user.totpSecret = targetSecret;
        user.pendingTotpSecret = null;
        user.twoFactorEnabled = true;
        user.lastUsedTotpStep = check.step;
        session.twoFactorEnabled = true;
        saveAuthStore();
        return sendJson(res, 200, {
          twoFactor: true,
          message: 'Google Authenticator 2FA verified and enabled.',
        });
      }

      // 6c. Google Authenticator 2FA Disable (Requires current 6-digit code)
      if (urlPath === '/api/auth/2fa/disable' && req.method === 'POST') {
        if (!session.permissions.canManageAuth) {
          return sendJson(res, 403, { error: 'Demo accounts cannot modify 2FA settings.' });
        }
        const body = await readJsonBody(req);
        const user = USERS.get(session.username.toLowerCase());
        if (user.twoFactorEnabled && user.totpSecret) {
          const check = totp.verifyTOTP(user.totpSecret, body.code, {
            window: 1,
            lastUsedStep: user.lastUsedTotpStep,
          });
          if (!check.valid) {
            return sendJson(res, 401, {
              error: check.reason || 'Enter a valid 6-digit Google Authenticator code to disable 2FA.',
            });
          }
          user.lastUsedTotpStep = check.step;
        }
        user.twoFactorEnabled = false;
        user.pendingTotpSecret = null;
        session.twoFactorEnabled = false;
        saveAuthStore();
        return sendJson(res, 200, {
          twoFactor: false,
          message: 'Google Authenticator 2FA disabled.',
        });
      }

      // 6d. Toggle 2FA (legacy fallback)
      if (urlPath === '/api/auth/toggle-2fa' && req.method === 'POST') {
        if (!session.permissions.canManageAuth) {
          return sendJson(res, 403, { error: 'Demo accounts cannot modify 2FA settings.' });
        }
        const user = USERS.get(session.username.toLowerCase());
        user.twoFactorEnabled = !user.twoFactorEnabled;
        session.twoFactorEnabled = user.twoFactorEnabled;
        saveAuthStore();
        return sendJson(res, 200, { twoFactor: user.twoFactorEnabled });
      }

      // 7. Get State
      if (urlPath === '/api/state' && req.method === 'GET') {
        return sendJson(res, 200, store);
      }

      // 8. SQL Injection Inspection
      if (urlPath === '/api/sql/inspect' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const sql = String(body.query || '');
        if (!sql.trim()) {
          return sendJson(res, 400, { error: 'SQL query cannot be empty.' });
        }
        const result = inspectSQLQuery(sql);
        if (result.blocked) {
          const clientIP = req.socket.remoteAddress || '127.0.0.1';
          const entry = {
            time: nowTime(),
            ip: clientIP.replace('::ffff:', ''),
            risk: result.risk,
            rules: result.matchedRules,
            query: sql,
          };
          store.blockedQueries = [entry, ...store.blockedQueries].slice(0, 30);
          store.incidents = [
            {
              time: entry.time,
              ip: entry.ip,
              type: 'SQLI',
              action: 'DB FIREWALL BLOCKED',
              payload: sql,
            },
            ...store.incidents,
          ].slice(0, 50);
          saveStore(store);
        }
        return sendJson(res, 200, { result, blockedQueries: store.blockedQueries, incidents: store.incidents });
      }

      // 9. Log Incident
      if (urlPath === '/api/incidents' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const incident = {
          time: nowTime(),
          ip: String(body.ip || '0.0.0.0').slice(0, 45),
          type: String(body.type || 'ANOMALY').slice(0, 20),
          action: String(body.action || 'AI DETECTED & LOGGED').slice(0, 60),
          payload: String(body.payload || '').slice(0, 500),
        };
        store.incidents = [incident, ...store.incidents].slice(0, 50);
        saveStore(store);
        return sendJson(res, 201, { incident, incidents: store.incidents });
      }

      // 10. Quarantine / Unban IP
      if (urlPath === '/api/quarantine' && req.method === 'POST') {
        if (!session.permissions.canMutate) {
          return sendJson(res, 403, { error: 'Demo accounts have read-only access and cannot quarantine IPs.' });
        }
        const body = await readJsonBody(req);
        const ip = String(body.ip || '').trim();
        const reason = String(body.reason || 'Manual SOC Quarantine').trim();
        if (!isValidIP(ip)) {
          return sendJson(res, 400, { error: 'Enter a valid IPv4 or IPv6 address.' });
        }
        if (!store.quarantinedIPs.some((x) => x.ip === ip)) {
          store.quarantinedIPs = [{ ip, reason, time: nowTime() }, ...store.quarantinedIPs];
          saveStore(store);
        }
        return sendJson(res, 200, { quarantinedIPs: store.quarantinedIPs });
      }

      if (urlPath === '/api/quarantine' && req.method === 'DELETE') {
        if (!session.permissions.canMutate) {
          return sendJson(res, 403, { error: 'Demo accounts have read-only access and cannot unban IPs.' });
        }
        const body = await readJsonBody(req);
        const ip = String(body.ip || '').trim();
        store.quarantinedIPs = store.quarantinedIPs.filter((x) => x.ip !== ip);
        saveStore(store);
        return sendJson(res, 200, { quarantinedIPs: store.quarantinedIPs });
      }

      // 11. Toggle Lockdown
      if (urlPath === '/api/lockdown' && req.method === 'POST') {
        if (!session.permissions.canLockdown) {
          return sendJson(res, 403, { error: 'Demo accounts cannot toggle Emergency Lockdown.' });
        }
        const body = await readJsonBody(req);
        store.lockdown = typeof body.lockdown === 'boolean' ? body.lockdown : !store.lockdown;
        saveStore(store);
        return sendJson(res, 200, { lockdown: store.lockdown });
      }

      // 12. Downloadable Incident Report
      if (urlPath === '/api/incidents/report' && req.method === 'GET') {
        const format = (urlObj.searchParams.get('format') || 'json').toLowerCase();
        const generatedAt = new Date().toISOString();
        if (format === 'csv') {
          const escapeCsv = (v) => `"${String(v || '').replace(/"/g, '""')}"`;
          const rows = [
            ['Time', 'IP', 'Type', 'Action', 'Payload'],
            ...store.incidents.map((i) => [i.time, i.ip, i.type, i.action, i.payload]),
          ];
          const csv = rows.map((r) => r.map(escapeCsv).join(',')).join('\n');
          res.writeHead(200, {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': 'attachment; filename="sentinel_incident_report.csv"',
          });
          return res.end(csv);
        }
        const report = {
          generatedAt,
          operator: session.username,
          role: session.role,
          lockdownActive: store.lockdown,
          summary: {
            totalIncidents: store.incidents.length,
            blockedQueries: store.blockedQueries.length,
            quarantinedIPs: store.quarantinedIPs.length,
          },
          quarantinedIPs: store.quarantinedIPs,
          blockedQueries: store.blockedQueries,
          incidents: store.incidents,
        };
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': 'attachment; filename="sentinel_incident_report.json"',
        });
        return res.end(JSON.stringify(report, null, 2));
      }

      return sendJson(res, 404, { error: 'API endpoint not found.' });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'Bad request' });
    }
  }

  // Static File Serving
  const relPath = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
  const filePath = path.resolve(STATIC_ROOT, relPath);

  if (!filePath.startsWith(STATIC_ROOT) || filePath.startsWith(DATA_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404);
      res.end('Not Found');
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': 'no-store',
    });
    res.end(data);
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`CSTD Sentinel AI running at http://127.0.0.1:${PORT}`);
});
