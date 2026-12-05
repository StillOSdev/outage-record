#!/usr/bin/env node
'use strict';
/**
 * TAMPER GATE, run in CI against the log a REAL collection just produced.
 *
 * The self-test's negative controls prove the chain logic on synthetic rows.
 * This proves it on the live artifact: a log that was actually written by
 * `collect` against real utility feeds this minute. It edits one recorded
 * customer count and FAILS THE BUILD if `verify` still accepts the log.
 *
 * A gate that only ever ran on fixtures would not notice if `collect` started
 * writing rows the verifier cannot check.
 */

const fs = require('fs');
const { execFileSync } = require('child_process');

const LEDGER = 'record/ledger.jsonl';

function verifyExit() {
  try {
    execFileSync(process.execPath, ['index.cjs', 'verify'], { stdio: 'pipe' });
    return 0;
  } catch (e) {
    return e.status == null ? -1 : e.status;
  }
}

if (!fs.existsSync(LEDGER)) {
  console.error(`FAIL  no ${LEDGER} - the live collection wrote nothing, so this gate proves nothing`);
  process.exit(1);
}
const original = fs.readFileSync(LEDGER, 'utf8');
const lines = original.split('\n').filter((l) => l.trim());
if (lines.length < 2) {
  console.error(`FAIL  ${LEDGER} has ${lines.length} row(s) - too few to tamper with meaningfully`);
  process.exit(1);
}

if (verifyExit() !== 0) {
  console.error('FAIL  the untampered live log does not verify - fix that before trusting this gate');
  process.exit(1);
}
console.log('PASS  the untampered live log verifies');

const checks = [];

// 1. Edit a recorded value in place.
const edited = lines.slice();
const row = JSON.parse(edited[edited.length - 1]);
row.detail = `${row.detail || ''} tampered`;
edited[edited.length - 1] = JSON.stringify(row);
fs.writeFileSync(LEDGER, `${edited.join('\n')}\n`);
checks.push(['an edited live row is rejected', verifyExit() !== 0]);

// 2. Delete a row from the middle.
const deleted = lines.slice();
deleted.splice(Math.floor(deleted.length / 2), 1);
fs.writeFileSync(LEDGER, `${deleted.join('\n')}\n`);
checks.push(['a deleted live row is rejected', verifyExit() !== 0]);

// 3. Truncate the log to a single row - a plausible "nothing happened" forgery.
fs.writeFileSync(LEDGER, `${lines[lines.length - 1]}\n`);
checks.push(['a truncated live log is rejected', verifyExit() !== 0]);

// 4. Empty the log entirely. Emptiness must never verify clean.
fs.writeFileSync(LEDGER, '');
checks.push(['an emptied live log is rejected', verifyExit() !== 0]);

fs.writeFileSync(LEDGER, original);
if (verifyExit() !== 0) {
  console.error('FAIL  could not restore the original log');
  process.exit(1);
}

let failed = 0;
for (const [name, ok] of checks) {
  if (!ok) failed++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`);
}
console.log(`\n${checks.length - failed}/${checks.length} tamper controls held on the live log`);
process.exit(failed ? 1 : 0);
