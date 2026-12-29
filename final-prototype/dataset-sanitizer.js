// Real Dataset Threat Scanner & Clean Sanitizer

const THREAT_RULES = [
  { id: 'SQLI', severity: 'CRITICAL', re: /(\bOR\b|\bAND\b)\s+(['"]?\w+['"]?\s*=\s*['"]?\w+['"]?|1\s*=\s*1|true)|\bUNION\b(\s+ALL)?\s+\bSELECT\b|;\s*(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|EXEC)\b|\b(SLEEP|BENCHMARK|WAITFOR\s+DELAY|PG_SLEEP|INFORMATION_SCHEMA|XP_CMDSHELL)\b/i },
  { id: 'XSS', severity: 'HIGH', re: /<\s*script\b|on\w+\s*=|javascript\s*:|<\s*(iframe|object|embed|svg)\b/i },
  { id: 'RCE', severity: 'CRITICAL', re: /(;\s*|\|\s*|&&\s*)(curl|wget|bash|sh|nc|python|powershell|cmd\.exe)\b|\$\([^)]+\)|`[^`]+`/i },
  { id: 'PATH_TRAVERSAL', severity: 'HIGH', re: /(\.\.[\/\\]){2,}|\/etc\/passwd|c:\\windows\\system32/i },
  { id: 'CSV_FORMULA', severity: 'MEDIUM', re: /^[=+\-@\t\r]/ },
  { id: 'CONTROL_CHARS', severity: 'LOW', re: /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/ },
];

function parseCsvRows(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;
  const src = String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === '"' && src[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\n') {
      row.push(cell);
      if (row.some((c) => c.trim() !== '')) rows.push(row);
      row = [];
      cell = '';
    } else {
      cell += ch;
    }
  }
  row.push(cell);
  if (row.some((c) => c.trim() !== '')) rows.push(row);
  return rows;
}

function parseDatasetInput(content, filename = '') {
  const raw = String(content || '').trim();
  if (!raw) return { headers: [], rows: [] };

  if (filename.toLowerCase().endsWith('.json') || raw.startsWith('[') || raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw);
      const arr = Array.isArray(parsed) ? parsed : Array.isArray(parsed.rows) ? parsed.rows : [parsed];
      const headers = Array.from(new Set(arr.flatMap((obj) => (obj && typeof obj === 'object' ? Object.keys(obj) : []))));
      const rows = arr.map((obj) => headers.map((h) => (obj && obj[h] !== undefined ? String(obj[h]) : '')));
      return { headers, rows };
    } catch {
      // Fallback to CSV
    }
  }

  const allRows = parseCsvRows(raw);
  if (allRows.length === 0) return { headers: [], rows: [] };
  return { headers: allRows[0], rows: allRows.slice(1) };
}

function sanitizeCell(value, matchedIds) {
  let clean = String(value ?? '');
  clean = clean.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  if (matchedIds.includes('XSS')) {
    clean = clean
      .replace(/<\s*script[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi, '[REMOVED_SCRIPT]')
      .replace(/<[^>]+>/g, '')
      .replace(/javascript\s*:/gi, '')
      .replace(/on\w+\s*=/gi, 'data-blocked-attr=');
  }
  if (matchedIds.includes('SQLI')) {
    clean = clean
      .replace(/--/g, '')
      .replace(/;\s*(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|EXEC)\b/gi, ' [BLOCKED_SQL]')
      .replace(/\bUNION\b(\s+ALL)?\s+\bSELECT\b/gi, '[BLOCKED_UNION]');
  }
  if (matchedIds.includes('RCE')) {
    clean = clean
      .replace(/(;\s*|\|\s*|&&\s*)(curl|wget|bash|sh|nc|python|powershell|cmd\.exe)\b/gi, ' [BLOCKED_CMD]')
      .replace(/\$\([^)]+\)/g, '[BLOCKED_SUBSHELL]')
      .replace(/`[^`]+`/g, '[BLOCKED_BACKTICK]');
  }
  if (matchedIds.includes('PATH_TRAVERSAL')) {
    clean = clean.replace(/(\.\.[\/\\])+/g, '');
  }
  if (/^[=+\-@\t\r]/.test(clean)) {
    clean = `'${clean}`;
  }
  return clean.trim();
}

function escapeCsvCell(v) {
  const s = String(v ?? '');
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function scanAndSanitizeDataset(content, filename = 'dataset.csv') {
  const { headers, rows } = parseDatasetInput(content, filename);
  if (headers.length === 0) {
    throw new Error('Dataset is empty or could not be parsed.');
  }

  const findings = [];
  const breakdown = { SQLI: 0, XSS: 0, RCE: 0, PATH_TRAVERSAL: 0, CSV_FORMULA: 0, CONTROL_CHARS: 0 };
  let sanitizedCells = 0;

  const cleanRows = rows.map((row, rIdx) =>
    headers.map((colName, cIdx) => {
      const original = String(row[cIdx] ?? '');
      const matched = THREAT_RULES.filter((rule) => rule.re.test(original));
      if (matched.length === 0) return original;

      const matchedIds = matched.map((m) => m.id);
      matchedIds.forEach((id) => { breakdown[id] = (breakdown[id] || 0) + 1; });
      const sanitized = sanitizeCell(original, matchedIds);
      if (sanitized !== original) sanitizedCells++;

      if (findings.length < 100) {
        findings.push({
          row: rIdx + 1,
          column: colName || `col_${cIdx + 1}`,
          threats: matchedIds,
          severity: matched[0].severity,
          original: original.slice(0, 140),
          sanitized: sanitized.slice(0, 140),
        });
      }
      return sanitized;
    })
  );

  const totalCells = rows.length * headers.length;
  const threatsFound = Object.values(breakdown).reduce((a, b) => a + b, 0);
  const cleanlinessScore = totalCells > 0 ? Math.max(0, Number((((totalCells - sanitizedCells) / totalCells) * 100).toFixed(2))) : 100;

  const sanitizedCsv = [
    headers.map(escapeCsvCell).join(','),
    ...cleanRows.map((r) => r.map(escapeCsvCell).join(',')),
  ].join('\n');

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
    sanitizedCsv,
  };
}

module.exports = { scanAndSanitizeDataset };
