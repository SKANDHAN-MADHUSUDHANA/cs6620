import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rowCells, findingLine, reportFindings } from './public/dashboard-format.js';

const SK = 'SCAN#2026-12-07T14:02:00.000Z#3f2b8c1e-9d4a-4c6b-8e2f-1a2b3c4d5e6f';

test('completed SAST row shows FAILED, its counts and a report link', () => {
  const c = rowCells({ SK, scanId: 'abc', type: 'SAST', status: 'COMPLETED', passed: false, high: 3, newCount: 1, fixedCount: 2 });
  assert.deepEqual(c, { time: '2026-12-07T14:02:00.000Z', type: 'SAST', result: 'FAILED', high: 3, newCount: 1, fixedCount: 2, scanId: 'abc' });
});

test('pentest passes when it has no HIGH', () => {
  assert.equal(rowCells({ SK, type: 'PENTEST', status: 'COMPLETED', high: 0 }).result, 'PASSED');
  assert.equal(rowCells({ SK, type: 'PENTEST', status: 'COMPLETED', high: 2 }).result, 'FAILED');
});

test('a scan that never ran shows its status, dashes and no link', () => {
  const c = rowCells({ SK, type: 'PENTEST', status: 'TIMED_OUT' });
  assert.equal(c.result, 'TIMED_OUT');
  assert.equal(c.time, '2026-12-07T14:02:00.000Z');
  assert.deepEqual([c.high, c.newCount, c.fixedCount, c.scanId], ['–', '–', '–', null]);
});

test('queuedAt wins over the sort key time', () => {
  assert.equal(rowCells({ SK, queuedAt: '2026-12-07T13:00:00.000Z', type: 'PENTEST', status: 'QUEUED' }).time, '2026-12-07T13:00:00.000Z');
});

test('an old row without the new fields still renders', () => {
  const c = rowCells({ SK, type: 'SAST', status: 'COMPLETED', passed: true, high: 0 });
  assert.equal(c.result, 'PASSED');
  assert.deepEqual([c.newCount, c.fixedCount, c.scanId], ['–', '–', null]);
});

test('a rejected scan shows its reason', () => {
  assert.equal(rowCells({ SK, type: 'PENTEST', status: 'REJECTED', rejectReason: 'token mismatch' }).result, 'REJECTED (token mismatch)');
});

test('finding lines and report findings for both scan types', () => {
  assert.equal(findingLine({ severity: 'HIGH', id: 'XSS', file: 'a.js', description: 'd' }), 'HIGH · XSS · a.js · d');
  assert.deepEqual(reportFindings({ findings: [{ severity: 'LOW', id: 'T', file: 'b.js', description: 'x', line: 4 }] }), ['LOW · T · b.js:4 · x']);
  assert.deepEqual(reportFindings({ url: 'http://t/api', results: [{ severity: 'HIGH', id: 'AUTH_MISSING', status: 'WARNING', details: 'open' }] }),
    ['HIGH · AUTH_MISSING · WARNING · open']);
  assert.deepEqual(reportFindings({}), []);
});
