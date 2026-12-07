// SecureShip dashboard: pure formatting, shared by the page and its unit tests.
const DASH = '–';
const orDash = (v) => (v === undefined || v === null ? DASH : v);

// One table row. COMPLETED scans show PASSED/FAILED; anything else shows its status,
// so "no findings" and "never ran" stay visibly different.
export const rowCells = (row) => {
  let result = row.status;
  if (row.status === 'COMPLETED') {
    const ok = row.type === 'SAST' ? row.passed === true : row.high === 0;
    result = ok ? 'PASSED' : 'FAILED';
  } else if (row.rejectReason) {
    result = `${row.status} (${row.rejectReason})`;
  }
  return {
    time: row.queuedAt || String(row.SK || '').split('#')[1] || DASH,
    type: row.type,
    result,
    high: orDash(row.high),
    newCount: orDash(row.newCount),
    fixedCount: orDash(row.fixedCount),
    scanId: row.scanId || null
  };
};

export const findingLine = (f) => `${f.severity} · ${f.id} · ${f.file} · ${f.description}`;

// Every finding in a report: SAST findings (with line numbers) or pentest test results
export const reportFindings = (report) => {
  if (Array.isArray(report.findings)) {
    return report.findings.map(f => `${f.severity} · ${f.id} · ${f.file}:${f.line} · ${f.description}`);
  }
  if (Array.isArray(report.results)) {
    return report.results.map(r => `${r.severity} · ${r.id} · ${r.status} · ${r.details}`);
  }
  return [];
};
