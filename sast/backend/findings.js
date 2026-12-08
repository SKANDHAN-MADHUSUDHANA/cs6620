// SecureShip: pure helpers for the PR scan (no AWS calls, so they can be unit tested).
// Fingerprints identify a finding across scans; the diff compares a scan with its baseline.
import { createHash } from 'crypto';

export const BASELINE_CAP = 1000;   // keeps the pointer row well under DynamoDB's 400 KB item limit
export const ROW_LIST_CAP = 100;    // new/fixed entries stored on a scan row

// .secureshipignore lines: trimmed, without blanks and # comments
export const parseIgnore = (lines) =>
  lines.map(l => String(l).trim()).filter(l => l && !l.startsWith('#'));

// Exact path, or a directory prefix when the pattern ends in /
export const isIgnored = (filename, patterns) =>
  patterns.some(p => filename === p || (p.endsWith('/') && filename.startsWith(p)));

export const fingerprint = (...parts) =>
  createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 16);

// Line numbers and evidence are left out, so a finding keeps its fingerprint when code moves
export const toSummary = ({ id, severity, file, description }) =>
  ({ fp: fingerprint(id, file, description), id, severity, file, description });

// inScope(baselineEntry) says whether this scan looked at that entry's file (or test)
export const diffFindings = (current, baseline, inScope) => {
  const seen = new Set();
  const deduped = current.filter(s => !seen.has(s.fp) && seen.add(s.fp));
  const baseFps = new Set(baseline.map(b => b.fp));
  return {
    newFindings: deduped.filter(s => !baseFps.has(s.fp)),
    fixedFindings: baseline.filter(b => inScope(b) && !seen.has(b.fp)),
    nextBaseline: [...deduped, ...baseline.filter(b => !inScope(b) && !seen.has(b.fp))].slice(0, BASELINE_CAP)
  };
};

// Splits the request into files to scan, deleted files and ignored files.
// scanned = every file this scan looked at, so its old findings can count as fixed.
export const splitFiles = (files, deletedFiles, patterns) => {
  const ignoredFiles = [];
  const keep = (name) => (isIgnored(name, patterns) ? (ignoredFiles.push(name), false) : true);
  const toScan = files.filter(f => keep(String(f.filename)));
  const deleted = deletedFiles.map(String).filter(keep);
  const scanned = new Set([...toScan.map(f => String(f.filename)), ...deleted]);
  return { toScan, deleted, ignoredFiles, scanned };
};

// Aliases every attribute name, so no DynamoDB reserved word can break the query
export const projection = (names) => ({
  ProjectionExpression: names.map(n => `#${n}`).join(', '),
  ExpressionAttributeNames: Object.fromEntries(names.map(n => [`#${n}`, n]))
});

export const isScanId = (s) =>
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(s));
