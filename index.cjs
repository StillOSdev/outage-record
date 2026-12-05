#!/usr/bin/env node
'use strict';
/**
 * outage-record - the outage history your utility does not keep.
 *
 * THE PROBLEM. Every electric utility serves a live outage map. None of them
 * serves yesterday's. The map is overwritten in place every few minutes, so
 * the question "how long was this feeder dark last Tuesday, and how many
 * customers were on it" has no public answer - and frequently no answer at the
 * utility either, outside an internal OMS nobody outside gets to query. When a
 * storm claim, a food-loss suit, a generator-sizing study or a reliability
 * audit needs that number today, the state of the art is a screenshot someone
 * remembered to take.
 *
 * WHAT THIS DOES. Normalizes utility outage feeds into one schema, and appends
 * every observation to a hash-chained, Ed25519-signed log that is never
 * rewritten. From that log it reconstructs outage EPISODES with explicit
 * bounds, and reports the intervals it could not see instead of smoothing over
 * them.
 *
 * FOUR RULES IT WILL NOT BEND. Each one is the difference between a record and
 * a decoration:
 *
 *  1. AN UNREADABLE FEED IS NO_INPUT, NEVER ZERO OUTAGES. "This utility is
 *     quiet" and "we could not reach this utility" are different facts. A tool
 *     that collapses them starts lying on your behalf the first time a feed
 *     goes down in a storm - which is precisely when it goes down.
 *
 *  2. A MISSING INTERVAL IS LISTED, NEVER INTERPOLATED. An episode's duration
 *     is reported as a bounded range, not a number: what we observed, and the
 *     widest it could have been given when we last saw the area clear. If the
 *     episode runs off either end of the record, that bound is UNBOUNDED and
 *     says so.
 *
 *  3. THE CHAIN IS VERIFIED BY RECOMPUTATION, NEVER BY TRUSTING A STORED
 *     FIELD. verify walks from genesis forward and recomputes every digest and
 *     every signature.
 *
 *  4. GRANULARITY IS DECLARED, NEVER UPGRADED. A county roll-up ("3 outages in
 *     Perquimans") is not three located events, and is never counted as such.
 *
 *   node index.cjs init                        generate the signing key
 *   node index.cjs collect [--config f.json]   poll every feed, append rows
 *   node index.cjs verify                      recompute chain + signatures
 *   node index.cjs episodes [--utility X]      reconstruct bounded episodes
 *   node index.cjs coverage [--days N]         per-utility observation gaps
 *   node index.cjs export [--out dir]          publishable dataset + report
 *   node index.cjs anchor                      print the head digest
 *   node index.cjs --self-test
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { ADAPTERS } = require('./adapters.cjs');

const LEDGER = process.env.OR_LEDGER || 'record/ledger.jsonl';
const KEYFILE = process.env.OR_KEY || 'record/signing-key.pem';
const PUBFILE = process.env.OR_PUB || 'record/signing-key.pub';
const ANCHORS = process.env.OR_ANCHORS || 'record/anchors.jsonl';
const GENESIS = '0'.repeat(64);

function die(msg, code = 2) {
  process.stderr.write(`outage-record: ${msg}\n`);
  process.exit(code);
}
function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i > -1 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : fallback;
}

/* ── canonical form ─────────────────────────────────────────────────────────
 * Key insertion order must not change a digest, or the same observation
 * written by two versions of this tool would break its own chain. */
function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === 'object') {
    const o = {};
    for (const k of Object.keys(v).sort()) o[k] = canonical(v[k]);
    return o;
  }
  return v;
}
const ser = (v) => JSON.stringify(canonical(v));
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

/** The digest covers the row's content AND its predecessor's digest, so the
 *  order of the record is part of what is signed. */
function rowDigest(row) {
  const { digest, signature, ...content } = row;
  void digest; void signature;
  return sha256(ser(content));
}

/* ── keys ───────────────────────────────────────────────────────────────── */
function ensureDirFor(file) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
}
function initKey(force = false) {
  if (fs.existsSync(KEYFILE) && !force) die(`${KEYFILE} already exists - refusing to overwrite a signing key`);
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  ensureDirFor(KEYFILE);
  fs.writeFileSync(KEYFILE, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(PUBFILE, publicKey.export({ type: 'spki', format: 'pem' }));
}
function loadPrivate() {
  if (!fs.existsSync(KEYFILE)) die(`no signing key at ${KEYFILE} - run: node index.cjs init`);
  return crypto.createPrivateKey(fs.readFileSync(KEYFILE));
}
function loadPublic(file = PUBFILE) {
  if (!fs.existsSync(file)) die(`no public key at ${file}`);
  return crypto.createPublicKey(fs.readFileSync(file));
}

/* ── ledger ─────────────────────────────────────────────────────────────── */
function readLedger(file = LEDGER) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter((l) => l.trim()).map((l, i) => {
    try { return JSON.parse(l); } catch (e) { return die(`ledger line ${i + 1} is not JSON: ${e.message}`); }
  });
}
const headDigest = (rows) => (rows.length ? rows[rows.length - 1].digest : GENESIS);

function appendRows(contents, { file = LEDGER, key }) {
  const rows = readLedger(file);
  let prev = headDigest(rows);
  const written = [];
  ensureDirFor(file);
  const buf = [];
  for (const c of contents) {
    const content = { prev, ...c };
    const digest = sha256(ser(content));
    const signature = crypto.sign(null, Buffer.from(digest, 'hex'), key).toString('base64');
    const row = { ...content, digest, signature };
    buf.push(JSON.stringify(row));
    written.push(row);
    prev = digest;
  }
  if (buf.length) fs.appendFileSync(file, `${buf.join('\n')}\n`);
  return written;
}

/* ── verify ─────────────────────────────────────────────────────────────── */
function verify(file = LEDGER, pubFile = PUBFILE) {
  const rows = readLedger(file);
  if (!rows.length) {
    return { ok: false, rows: 0, head: null, errors: ['NO_INPUT: the ledger is empty or absent - that is not a clean verification'] };
  }
  const pub = loadPublic(pubFile);
  const errors = [];
  let prev = GENESIS;
  rows.forEach((row, i) => {
    const n = i + 1;
    if (row.prev !== prev) {
      errors.push(`row ${n}: prev is ${String(row.prev).slice(0, 12)}, the chain expects ${prev.slice(0, 12)} - a row was removed, reordered or inserted`);
    }
    const recomputed = rowDigest(row);
    if (recomputed !== row.digest) errors.push(`row ${n}: digest mismatch - content was altered after signing`);
    try {
      if (!crypto.verify(null, Buffer.from(recomputed, 'hex'), pub, Buffer.from(String(row.signature), 'base64'))) {
        errors.push(`row ${n}: signature does not verify against ${pubFile}`);
      }
    } catch (e) {
      errors.push(`row ${n}: signature unverifiable: ${e.message}`);
    }
    prev = row.digest;
  });
  return { ok: errors.length === 0, rows: rows.length, head: prev, errors };
}

/* ── episode reconstruction ─────────────────────────────────────────────────
 * This is the part that does not exist anywhere else, so it is the part that
 * has to be honest about what it does not know.
 *
 * Per utility, the ledger holds one TOTAL row per poll (the tick) plus one AREA
 * row per area that had a live outage at that tick. Against the ordered tick
 * list, each area is in exactly one of three states at every tick:
 *
 *   PRESENT  the tick succeeded and the area was in it      -> out
 *   ABSENT   the tick succeeded and the area was NOT in it   -> restored
 *   UNKNOWN  the tick returned NO_INPUT                      -> we cannot say
 *
 * An episode is a maximal run of ticks containing at least one PRESENT, broken
 * only by an ABSENT. An UNKNOWN tick never breaks a run and never joins two -
 * it is recorded as an unobserved interior interval, because inferring either
 * way would be inventing the exact fact a user came here for.
 *
 * Duration is therefore a RANGE, never a number:
 *   observed_minutes  last PRESENT - first PRESENT. A hard lower bound.
 *   max_minutes       first ABSENT after - last ABSENT before. The widest the
 *                     episode could have been. UNBOUNDED (null) if the episode
 *                     touches either end of the record, because an outage that
 *                     was already running when we started looking has no
 *                     knowable start. */

/* ── anchoring ──────────────────────────────────────────────────────────────
 * THE ATTACK THIS ANSWERS, which is correct and fatal if unanswered:
 * the chain is signed by OUR key, so we could have written any history we
 * liked and signed it after the fact. Internal consistency proves integrity
 * since signing. It proves nothing about WHEN.
 *
 * An anchor is the head digest committed to a place we do not control, at a
 * time we cannot alter. The anchor file is itself chained, so anchors cannot
 * be reordered or dropped either.
 *
 * WHAT AN ANCHOR PROVES, stated narrowly on purpose:
 *   the record contained exactly N rows ending in this digest, no later than
 *   the moment the third party timestamped it.
 *
 * WHAT IT DOES NOT PROVE, and no anchor ever can:
 *   that the observations were accurate, or that the utility published what we
 *   recorded. For that, the provenance block names the exact vendor URL the
 *   row came from, and any reader can poll the same URL themselves.
 *
 * A back-dated history is still impossible to construct, because every anchor
 * after the forged interval would have to be re-timestamped by a third party
 * that has already published its own ordering. That is the whole point. */
function anchorStore(file = ANCHORS) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l));
}

function writeAnchor({ file = ANCHORS, note = null } = {}) {
  const v = verify();
  if (!v.ok) {
    process.stderr.write(`${v.errors.join('\n')}\n`);
    die('refusing to anchor a ledger that does not verify');
  }
  const prior = anchorStore(file);
  const last = prior.length ? prior[prior.length - 1] : null;
  // An anchor must never go backwards. A head that regressed means the ledger
  // was truncated or replaced, which is exactly what anchoring exists to catch.
  if (last && v.rows < last.rows) {
    die(`refusing to anchor: the ledger has ${v.rows} rows but anchor ${prior.length} recorded ${last.rows}`
      + ' - rows were removed from a ledger that was already anchored');
  }
  const content = {
    seq: prior.length + 1,
    anchored_at: new Date().toISOString(),
    rows: v.rows,
    head: v.head,
    prev_anchor: last ? last.anchor_digest : GENESIS,
    note,
  };
  const anchor_digest = sha256(ser(content));
  const key = loadPrivate();
  const row = { ...content, anchor_digest, signature: crypto.sign(null, Buffer.from(anchor_digest, 'hex'), key).toString('base64') };
  ensureDirFor(file);
  fs.appendFileSync(file, `${JSON.stringify(row)}\n`);
  return row;
}

function verifyAnchors(file = ANCHORS, pubFile = PUBFILE) {
  const rows = anchorStore(file);
  if (!rows.length) return { ok: false, anchors: 0, errors: ['NO_INPUT: no anchors recorded - the record has no third-party time evidence at all'] };
  const pub = loadPublic(pubFile);
  const errors = [];
  let prev = GENESIS;
  let lastRows = 0;
  rows.forEach((r, i) => {
    const n = i + 1;
    if (r.seq !== n) errors.push(`anchor ${n}: seq is ${r.seq} - an anchor was dropped or reordered`);
    if (r.prev_anchor !== prev) errors.push(`anchor ${n}: prev_anchor does not match anchor ${n - 1}`);
    const { anchor_digest, signature, ...content } = r;
    void signature;
    const recomputed = sha256(ser(content));
    if (recomputed !== anchor_digest) errors.push(`anchor ${n}: digest mismatch - the anchor was altered after signing`);
    try {
      if (!crypto.verify(null, Buffer.from(recomputed, 'hex'), pub, Buffer.from(String(r.signature), 'base64'))) {
        errors.push(`anchor ${n}: signature does not verify`);
      }
    } catch (e) { errors.push(`anchor ${n}: signature unverifiable: ${e.message}`); }
    // Monotonic row count: the record may only ever grow.
    if (r.rows < lastRows) errors.push(`anchor ${n}: rows went backwards, ${lastRows} -> ${r.rows}`);
    lastRows = r.rows;
    prev = anchor_digest;
  });
  return { ok: errors.length === 0, anchors: rows.length, head: prev, errors };
}

/* ── ETR accuracy ───────────────────────────────────────────────────────────
 * The derived metric that does not exist anywhere, and the reason it does not.
 *
 * Kubra feeds carry three ETR states, one of which - 'ETR-EXP' - is the
 * utility's own feed stating that its published restoration estimate has
 * expired while the power is still out. It is overwritten within minutes. The
 * firms with the feed relationships to collect it at scale sell to utilities
 * and give the product away free to utilities and emergency management, so
 * publishing a record of whose estimates expire is against their interest, not
 * beyond their ability. That is why the series does not exist.
 *
 * TWO CONSTRAINTS ON THIS METRIC, both load-bearing:
 *
 *  1. OBSERVATION, NEVER ACCUSATION. The verdicts are MET, MISSED,
 *     NO_ESTIMATE and PENDING. There is deliberately no verdict that
 *     characterises intent, competence or conduct. "The estimate was
 *     2026-12-05T04:30Z and the area was still out at 05:10Z" is a fact.
 *     Anything beyond it is the reader's inference, not this record's claim.
 *
 *  2. MISSED REQUIRES A POSITIVE OBSERVATION, NEVER AN ABSENCE. An area is
 *     MISSED only when it was OBSERVED still out after its own published
 *     estimate, or the feed itself reported the estimate EXPIRED. An episode
 *     whose estimate passed during an interval we could not see is PENDING -
 *     the slip is unproven and must not be counted. The whole value of this
 *     metric is that it is conservative against the utility. */
function etrAccuracy(open, publishedEtrs, lastSeen, closingAbsentTs) {
  const { etrState: deriveEtrState } = require('./adapters.cjs');
  const states = open.samples.map((s) => s.etr_state || deriveEtrState(s.etr));
  const lapsedStateObs = states.filter((s) => s === 'EXPIRED').length;
  const otherStates = [...new Set(states.filter((s) => /^(UNKNOWN|UNPARSEABLE)_/.test(s)))];

  /* THE OBSERVED LAPSE TEST, and why it is built this way.
   *
   * A utility revising its estimate is normal operations, not a miss. An
   * earlier version of this measured slip against the FIRST estimate ever
   * published, which marked a revised-then-restored outage MISSED. That
   * overstated against the utility and was wrong.
   *
   * The test that survives revision: at each observation, compare the area's
   * CURRENTLY PUBLISHED estimate against the time of that observation. If the
   * area was still carrying an outage while its own live estimate was already
   * in the past, that is a lapse observed directly, against whatever estimate
   * the utility had in force at that instant. Revisions are handled for free,
   * because we only ever use the estimate that was live when we looked. */
  let maxSlip = 0;
  let lapseAt = null;
  let lapseAgainst = null;
  open.samples.forEach((smp, i) => {
    const raw = smp.etr;
    if (!raw || /^ETR-/.test(raw)) return;
    const due = Date.parse(raw);
    if (Number.isNaN(due)) return;
    const seenAt = Date.parse(open.appearances[i]);
    const slip = Math.round((seenAt - due) / 60000);
    if (slip > 0 && slip > maxSlip) { maxSlip = slip; lapseAt = open.appearances[i]; lapseAgainst = raw; }
  });

  const parseable = publishedEtrs;
  const lastPublished = parseable.length ? parseable[parseable.length - 1] : null;

  let verdict;
  let evidence = null;
  if (maxSlip > 0) {
    // The only basis for MISSED: a direct observation of the area still out
    // while its own live estimate had already passed.
    verdict = 'MISSED';
    evidence = `observed still carrying an outage at ${lapseAt} against its own then-published estimate of ${lapseAgainst}`;
  } else if (!parseable.length) {
    verdict = 'NO_ESTIMATE';
  } else if (closingAbsentTs && lastPublished && Date.parse(closingAbsentTs) <= Date.parse(lastPublished)) {
    verdict = 'MET';
  } else {
    verdict = 'PENDING';
  }

  return {
    etr_revisions: parseable.length,
    etr_first_published: parseable.length ? parseable[0] : null,
    etr_last_published: lastPublished,
    /* NOT a verdict input, and deliberately named for what is PROVEN about it.
     *
     * 'ETR-EXP' is one of at least four distinct ETR states in the feed
     * (ETR-EXP, ETR-ASSESSING, ETR-NULL, ETR-PENDING). The vendor's own
     * localisation bundle renders EXP, ASSESSING and NULL with the SAME
     * customer-facing string, "Assessing Condition", so a member of the public
     * reading the map cannot distinguish them. The data can.
     *
     * What is proven: the feed carries a distinction the published map hides.
     * What is NOT proven, and must not be claimed: what the three letters
     * stand for, or that the operator is conceding anything. An earlier
     * version of this field asserted the feed "reported its estimate
     * EXPIRED". That was inference from a token name and is retracted. */
    etr_state_lapsed_observations: lapsedStateObs,
    etr_observed_slip_minutes: maxSlip > 0 ? maxSlip : null,
    etr_lapse_observed_at: lapseAt,
    etr_lapse_against_estimate: lapseAgainst,
    etr_other_states_seen: otherStates,
    etr_verdict: verdict,
    etr_evidence: evidence,
  };
}

/** Per-utility roll-up of the above. Episodes whose outcome is unproven are
 *  reported as PENDING and are EXCLUDED from the denominator - a rate computed
 *  over cases we could not see would overstate whichever way it leaned. */
function etrScorecard(file = LEDGER) {
  const eps = episodes(file);
  const by = new Map();
  for (const e of eps) {
    if (!by.has(e.utility)) {
      by.set(e.utility, {
        utility: e.utility, episodes: 0, met: 0, missed: 0, no_estimate: 0, pending: 0, state_lapsed_episodes: 0, slips: [], customers_under_missed: 0, unrecognised: new Set(),
      });
    }
    const u = by.get(e.utility);
    u.episodes++;
    if (e.etr_verdict === 'MET') u.met++;
    else if (e.etr_verdict === 'MISSED') u.missed++;
    else if (e.etr_verdict === 'NO_ESTIMATE') u.no_estimate++;
    else u.pending++;
    if (e.etr_state_lapsed_observations > 0) u.state_lapsed_episodes++;
    if (e.etr_observed_slip_minutes) u.slips.push(e.etr_observed_slip_minutes);
    if (e.etr_verdict === 'MISSED') u.customers_under_missed += e.peak_customers_affected || 0;
    for (const s of e.etr_unrecognised_states || []) u.unrecognised.add(s);
  }
  return [...by.values()].map((u) => {
    const decided = u.met + u.missed;
    u.slips.sort((a, b) => a - b);
    return {
      utility: u.utility,
      episodes: u.episodes,
      decided,
      met: u.met,
      missed: u.missed,
      no_estimate: u.no_estimate,
      pending: u.pending,
      state_lapsed_episodes: u.state_lapsed_episodes,
      // Null, not zero, when nothing was decidable. A rate over an empty
      // denominator is the false-zero defect wearing a percentage sign.
      missed_rate: decided ? Number((u.missed / decided).toFixed(3)) : null,
      median_observed_slip_minutes: u.slips.length ? u.slips[Math.floor(u.slips.length / 2)] : null,
      max_observed_slip_minutes: u.slips.length ? u.slips[u.slips.length - 1] : null,
      customers_under_missed_estimate: u.customers_under_missed,
      unrecognised_etr_states: [...u.unrecognised],
    };
  }).sort((a, b) => (b.missed_rate ?? -1) - (a.missed_rate ?? -1) || b.episodes - a.episodes);
}

function episodes(file = LEDGER, filterUtility = null) {
  const rows = readLedger(file);
  const byUtility = new Map();
  for (const r of rows) {
    if (!r.utility) continue;
    if (filterUtility && r.utility !== filterUtility) continue;
    if (!byUtility.has(r.utility)) byUtility.set(r.utility, { ticks: new Map() });
    const u = byUtility.get(r.utility);
    if (!u.ticks.has(r.ts)) u.ticks.set(r.ts, { ts: r.ts, status: null, areas: new Map() });
    const tick = u.ticks.get(r.ts);
    if (r.kind === 'TOTAL') {
      tick.status = r.status;
      tick.total = r.total || null;
      tick.granularity = r.granularity || null;
      tick.source_generated = r.source_generated || null;
    } else if (r.kind === 'AREA') {
      tick.areas.set(r.area.area_id, r.area);
    }
  }

  const out = [];
  for (const [utility, u] of [...byUtility.entries()].sort()) {
    const ticks = [...u.ticks.values()].sort((a, b) => a.ts.localeCompare(b.ts));
    // A tick with AREA rows but no TOTAL row is a truncated write. Treat it as
    // UNKNOWN rather than quietly trusting a half-written poll.
    for (const t of ticks) if (t.status == null) t.status = 'NO_INPUT_TRUNCATED_TICK';

    const areaIds = new Set();
    for (const t of ticks) for (const id of t.areas.keys()) areaIds.add(id);

    for (const id of [...areaIds].sort()) {
      let open = null;
      let lastAbsentTs = null;
      const flush = (closingAbsentTs) => {
        if (!open) return;
        const first = open.appearances[0];
        const last = open.appearances[open.appearances.length - 1];
        const observedMin = Math.round((Date.parse(last) - Date.parse(first)) / 60000);
        const maxMin = (open.priorAbsent && closingAbsentTs)
          ? Math.round((Date.parse(closingAbsentTs) - Date.parse(open.priorAbsent)) / 60000)
          : null;
        // The widest gap between two consecutive observations inside the
        // episode. A caller deciding whether 4h of darkness is credible needs
        // to know it was reconstructed from polls 3h apart.
        let maxGap = 0;
        for (let i = 1; i < open.appearances.length; i++) {
          maxGap = Math.max(maxGap, Math.round((Date.parse(open.appearances[i]) - Date.parse(open.appearances[i - 1])) / 60000));
        }
        const peak = open.samples.reduce((m, s) => Math.max(m, s.customers_affected || 0), 0);
        const causes = [...new Set(open.samples.map((s) => s.cause).filter(Boolean))];
        const etrs = [...new Set(open.samples.map((s) => s.etr).filter(Boolean))]
          .filter((v) => !/^ETR-/.test(v) && !Number.isNaN(Date.parse(v))).sort();
        const latest = open.samples[open.samples.length - 1];
        const etr = etrAccuracy(open, etrs, last, closingAbsentTs);
        out.push({
          utility,
          area_id: id,
          area_name: latest.area_name,
          area_kind: latest.area_kind,
          parent: latest.parent || null,
          granularity: open.granularity,
          first_seen: first,
          last_seen: last,
          observations: open.appearances.length,
          still_open: closingAbsentTs === null,
          duration_observed_minutes: observedMin,
          duration_max_minutes: maxMin,
          duration_bound: maxMin === null
            ? (open.priorAbsent ? 'UNBOUNDED_END' : (closingAbsentTs ? 'UNBOUNDED_START' : 'UNBOUNDED_BOTH'))
            : 'BOUNDED',
          max_observation_gap_minutes: maxGap,
          unobserved_interior_ticks: open.unobserved,
          peak_customers_affected: peak,
          last_customers_affected: latest.customers_affected,
          customers_served: latest.customers_served,
          outage_count_last: latest.outage_count,
          causes,
          etrs_published: etrs,
          ...etr,
          utility_stated_began: open.samples.map((s) => s.began).filter(Boolean)[0] || null,
          lat: latest.lat,
          lon: latest.lon,
        });
        open = null;
      };

      for (const t of ticks) {
        const present = t.areas.has(id);
        const ok = t.status === 'OK';
        if (!ok) {
          if (open) open.unobserved.push({ ts: t.ts, status: t.status });
          continue;
        }
        if (present) {
          if (!open) {
            open = {
              appearances: [], samples: [], unobserved: [], priorAbsent: lastAbsentTs, granularity: t.granularity,
            };
          }
          open.appearances.push(t.ts);
          open.samples.push(t.areas.get(id));
        } else {
          flush(t.ts);
          lastAbsentTs = t.ts;
        }
      }
      flush(null);
    }
  }
  return out.sort((a, b) => b.first_seen.localeCompare(a.first_seen));
}

/* ── coverage ───────────────────────────────────────────────────────────────
 * What a consumer of this record is entitled to know before quoting it: for
 * each utility, how often we actually looked, and when we did not. */
/* ── per-incident reconstruction ───────────────────────────────────────────
 *
 * The county roll-up can only ever say "3 outages in this county". The cluster
 * tiles carry the utility's OWN incident id, which is a stable key - so an
 * incident can be followed across ticks and given a duration, a crew-status
 * trajectory and a cause.
 *
 * THE BOUND IS THE SAME ONE EPISODES USE AND FOR THE SAME REASON.
 * `duration_observed_minutes` is first-seen to last-seen: a hard LOWER bound.
 * An id seen in exactly one tick gets 0, and 0 is not a claim that the outage
 * lasted no time - it is a claim that we saw it once. There is no upper bound
 * here at all, because the tiles are enumerated only over areas the county
 * report flagged, so an incident can leave our tile set while still running.
 * Printing an upper bound would be inventing one.
 */
function incidents(file = LEDGER, utility = null) {
  const rows = readLedger(file);
  const byKey = new Map();
  const clusteredOnly = new Set();
  for (const r of rows) {
    if (r.kind === 'TOTAL' && r.event_coverage && r.event_coverage.status === 'CLUSTERED_ONLY') {
      clusteredOnly.add(r.utility);
    }
    if (r.kind !== 'EVENT' || !r.event || !r.event.incident_id) continue;
    if (utility && r.utility !== utility) continue;
    const key = `${r.utility}|${r.event.incident_id}`;
    let x = byKey.get(key);
    if (!x) {
      x = {
        utility: r.utility,
        incident_id: r.event.incident_id,
        first_seen: r.ts,
        last_seen: r.ts,
        ticks: 0,
        peak_customers_affected: null,
        crew_status_trajectory: [],
        last_crew_status: null,
        last_cause: null,
        etr_state: null,
        etr_range: null,
        lat: r.event.lat,
        lon: r.event.lon,
      };
      byKey.set(key, x);
    }
    if (r.ts < x.first_seen) x.first_seen = r.ts;
    if (r.ts > x.last_seen) x.last_seen = r.ts;
    x.ticks += 1;
    if (typeof r.event.customers_affected === 'number'
      && (x.peak_customers_affected === null || r.event.customers_affected > x.peak_customers_affected)) {
      x.peak_customers_affected = r.event.customers_affected;
    }
    const cs = r.event.crew_status || null;
    if (cs && x.crew_status_trajectory[x.crew_status_trajectory.length - 1] !== cs) x.crew_status_trajectory.push(cs);
    x.last_crew_status = cs || x.last_crew_status;
    x.last_cause = r.event.cause || x.last_cause;
    x.etr_state = r.event.etr_state;
    x.etr_range = r.event.etr_range;
  }
  const out = [...byKey.values()].map((x) => ({
    ...x,
    duration_observed_minutes: Math.round((Date.parse(x.last_seen) - Date.parse(x.first_seen)) / 60000),
  })).sort((a, b) => b.duration_observed_minutes - a.duration_observed_minutes
    || (b.peak_customers_affected || 0) - (a.peak_customers_affected || 0));

  /* THE DISCLOSURE-PARITY CUT. `etr_state` NONE means the structured field says
   * no estimate exists; a non-empty `etr_range` is a restoration window being
   * shown to the customer at the same instant. Both observed on one incident. */
  const disagreements = out.filter((x) => x.etr_state === 'NONE' && x.etr_range && !/pending/i.test(x.etr_range));
  return { rows: out, etr_disagreements: disagreements, clustered_only: [...clusteredOnly] };
}

function coverage(file = LEDGER, days = null, now = Date.now()) {
  const rows = readLedger(file).filter((r) => r.kind === 'TOTAL');
  const cutoff = days ? now - days * 86400000 : null;
  const byUtility = new Map();
  for (const r of rows) {
    if (cutoff && Date.parse(r.ts) < cutoff) continue;
    if (!byUtility.has(r.utility)) byUtility.set(r.utility, []);
    byUtility.get(r.utility).push(r);
  }
  const report = [];
  for (const [utility, list] of [...byUtility.entries()].sort()) {
    list.sort((a, b) => a.ts.localeCompare(b.ts));
    const ok = list.filter((r) => r.status === 'OK');
    const gaps = [];
    for (let i = 1; i < list.length; i++) {
      gaps.push(Math.round((Date.parse(list[i].ts) - Date.parse(list[i - 1].ts)) / 60000));
    }
    gaps.sort((a, b) => a - b);
    const noInput = list.filter((r) => r.status !== 'OK');
    report.push({
      utility,
      adapter: list[list.length - 1].adapter,
      granularity: (ok[ok.length - 1] || {}).granularity || null,
      ticks: list.length,
      ticks_ok: ok.length,
      ticks_no_input: noInput.length,
      first_tick: list[0].ts,
      last_tick: list[list.length - 1].ts,
      median_gap_minutes: gaps.length ? gaps[Math.floor(gaps.length / 2)] : null,
      max_gap_minutes: gaps.length ? gaps[gaps.length - 1] : null,
      no_input_reasons: [...new Set(noInput.map((r) => String(r.detail || '').slice(0, 90)))].slice(0, 5),
      // An all-NO_INPUT utility must never read as a quiet one.
      verdict: ok.length === 0 ? 'NEVER_READ' : (noInput.length ? 'PARTIAL' : 'COMPLETE'),
    });
  }
  return report;
}


/* ── the publication gate ───────────────────────────────────────────────────
 * WHY THIS IS CODE AND NOT A POLICY.
 *
 * The only real hazard in this record is not the collection, which reads
 * public URLs. It is publishing an inference the data does not support -
 * reading an enabled override CAPABILITY as a tampered figure, or a missed-ETR
 * rate off a denominator of three. A promise to be careful about that is worth
 * nothing, because it has to be kept by whoever is in a hurry at the time.
 *
 * So the rules are a renderer that REFUSES. Every claim this project is
 * willing to make in public comes out of `findings`, and anything the evidence
 * does not reach is emitted as a named WITHHELD line with the reason, never
 * silently dropped - a silent drop reads as "nothing to see".
 *
 * THE FOUR REFUSALS:
 *  1. An override is publishable ONLY from a recorded generation where the
 *     feed's own overwritten flag was TRUE. A capability-only state is
 *     rendered as capability, explicitly labelled NOT A FINDING.
 *  2. A rate requires a real denominator and a real observation span. Below
 *     either, the count is published and the RATE is withheld.
 *  3. No rendered line may contain conduct vocabulary. The self-test fails the
 *     build if it does.
 *  4. Every published figure names the command that recomputes it. */
const GATE = {
  min_decided_for_rate: 20,
  min_span_hours_for_rate: 168,
  banned: /\b(violat\w*|negligen\w*|fraud\w*|lied|lying|deceiv\w*|misled|misleading|cover[- ]?up|conceal\w*|falsif\w*|tamper\w*|manipulat\w*)\b/i,
};

function findings(file = LEDGER, now = Date.now()) {
  const rows = readLedger(file).filter((r) => r.kind === 'TOTAL');
  const published = [];
  const withheld = [];
  const spanHours = rows.length
    ? (Date.parse(rows[rows.length - 1].ts) - Date.parse(rows[0].ts)) / 3600000 : 0;

  /* 1. OVERRIDES - event evidence only. */
  const overwriteEvents = rows.filter((r) => r.overwritten_this_generation
    && (r.overwritten_this_generation.customers_affected_overwritten
      || r.overwritten_this_generation.etr_overwritten));
  const capabilityOnly = [...new Set(rows.filter((r) => r.override_permissions
    && (r.override_permissions.customers_affected_override_enabled
      || r.override_permissions.etr_override_enabled)).map((r) => r.utility))];

  if (overwriteEvents.length) {
    published.push({
      claim: 'overwritten_public_figure',
      text: `${overwriteEvents.length} recorded generation(s) in which a utility feed reported its own published figure was overwritten`,
      utilities: [...new Set(overwriteEvents.map((r) => r.utility))],
      recompute: 'node index.cjs findings',
    });
  } else {
    withheld.push({
      claim: 'overwritten_public_figure',
      reason: 'no recorded generation carried an overwritten flag - an enabled capability is NOT evidence a figure was overwritten',
      capability_enabled_on: capabilityOnly,
    });
  }
  if (capabilityOnly.length) {
    published.push({
      claim: 'override_capability_enabled',
      text: `${capabilityOnly.length} utility(ies) publish that an operator override of a public figure is ENABLED on their deployment. This is a configuration state. It is NOT A FINDING about any published number.`,
      utilities: capabilityOnly,
      recompute: 'node index.cjs findings',
    });
  }

  /* 2. PUBLICATION PAUSED / PAGE MODE - a transition is the fact. */
  const paused = rows.filter((r) => r.publish && r.publish.pause_publish);
  if (paused.length) {
    published.push({
      claim: 'map_publication_paused',
      text: `${paused.length} recorded generation(s) in which a utility had publication of its own outage map paused`,
      utilities: [...new Set(paused.map((r) => r.utility))],
      recompute: 'node index.cjs findings',
    });
  } else {
    withheld.push({ claim: 'map_publication_paused', reason: 'no recorded generation had pausePublish true' });
  }
  const modes = [...new Set(rows.map((r) => (r.publish || {}).page_mode).filter(Boolean))];
  if (modes.length > 1) {
    published.push({
      claim: 'page_mode_transition', text: `page mode changed within the record: ${modes.join(', ')}`, recompute: 'node index.cjs findings',
    });
  } else {
    withheld.push({ claim: 'page_mode_transition', reason: `only one page mode observed (${modes[0] || 'none'}) - no transition to report` });
  }

  /* 3. ETR - counts always, RATES only with a denominator and a span. */
  for (const u of etrScorecard(file)) {
    if (u.missed > 0) {
      published.push({
        claim: 'observed_past_own_estimate',
        text: `${u.utility}: ${u.missed} episode(s) observed still carrying an outage while that area's own then-published restoration estimate had already passed`,
        recompute: 'node index.cjs etr',
      });
    }
    /* Published as a DISCLOSURE-PARITY fact, not a performance claim. The
     * proven content is that the feed distinguishes states the public map
     * renders identically. Nothing here characterises the operator. */
    if (u.state_lapsed_episodes > 0) {
      published.push({
        claim: 'etr_state_hidden_from_public_map',
        text: `${u.utility}: ${u.state_lapsed_episodes} episode(s) carried the ETR-EXP state. The vendor bundle renders ETR-EXP, ETR-ASSESSING and ETR-NULL with one identical customer-facing string, so the public map does not distinguish them. The feed does.`,
        recompute: 'node index.cjs etr',
      });
    }
    if (u.missed_rate !== null && u.decided >= GATE.min_decided_for_rate && spanHours >= GATE.min_span_hours_for_rate) {
      published.push({
        claim: 'etr_missed_rate', text: `${u.utility}: published estimate not met in ${u.missed} of ${u.decided} decided episodes`, recompute: 'node index.cjs etr',
      });
    } else if (u.missed_rate !== null) {
      withheld.push({
        claim: 'etr_missed_rate',
        utility: u.utility,
        reason: `rate withheld: ${u.decided} decided episode(s) over ${spanHours.toFixed(1)}h`
          + ` - needs ${GATE.min_decided_for_rate} and ${GATE.min_span_hours_for_rate}h. The COUNT is published; the rate is not.`,
      });
    }
  }

  /* 4. NEVER_READ must appear, so absence never reads as calm. */
  const never = coverage(file).filter((c) => c.verdict === 'NEVER_READ').map((c) => c.utility);
  if (never.length) {
    published.push({ claim: 'never_read', text: `${never.length} configured utility(ies) were NEVER successfully read. Nothing in this record describes them.`, utilities: never, recompute: 'node index.cjs coverage' });
  }

  /* 3 (gate) - conduct vocabulary is refused outright. */
  const offending = published.filter((p) => GATE.banned.test(p.text));
  void now;
  return {
    span_hours: Number(spanHours.toFixed(2)), ticks: rows.length, published, withheld, gate_violations: offending,
  };
}

/* ── collect ────────────────────────────────────────────────────────────── */
async function collect() {
  const configPath = arg('config', 'outage-record.json');
  if (!fs.existsSync(configPath)) die(`no config at ${configPath}`);
  let cfg;
  try { cfg = JSON.parse(fs.readFileSync(configPath, 'utf8')); } catch (e) { return die(`config is not JSON: ${e.message}`); }
  if (!Array.isArray(cfg.utilities) || !cfg.utilities.length) die('config lists no utilities - refusing to write an empty collection');

  const only = arg('only', null);
  const targets = only ? cfg.utilities.filter((u) => u.utility === only || u.adapter === only) : cfg.utilities;
  if (!targets.length) die(`--only ${only} matched no configured utility`);

  const key = loadPrivate();
  const ts = new Date().toISOString();
  const contents = [];
  const lines = [];

  for (const target of targets) {
    const fn = ADAPTERS[target.adapter];
    let res;
    if (!fn) {
      res = {
        status: 'NO_INPUT', detail: `unknown adapter "${target.adapter}"`, granularity: null, source_generated: null, total: null, areas: null,
      };
    } else {
      try {
        res = await fn(target);
      } catch (e) {
        // An adapter that throws is NO_INPUT about our reader, never a claim
        // that the utility had no outages.
        res = {
          status: 'NO_INPUT', detail: `adapter threw: ${e.message}`, granularity: null, source_generated: null, total: null, areas: null,
        };
      }
    }
    contents.push({
      ts,
      kind: 'TOTAL',
      utility: target.utility,
      states: target.states || null,
      adapter: target.adapter,
      status: res.status,
      detail: res.detail,
      granularity: res.granularity,
      source_generated: res.source_generated,
      total: res.total,
      publish: res.publish || null,
      overwritten_this_generation: res.overwritten_this_generation || null,
      override_permissions: res.override_permissions || null,
      // The event pull's own coverage, on the TOTAL row, so a reader never has
      // to infer from an absence of EVENT rows whether there were no incidents
      // or whether we could not read them. UNVERIFIED_PATH is a stated gap.
      event_coverage: res.event_coverage || null,
      provenance: res.provenance || null,
    });
    for (const area of res.areas || []) {
      contents.push({
        ts, kind: 'AREA', utility: target.utility, adapter: target.adapter, status: 'OK', granularity: res.granularity, area,
      });
    }
    // EVENT rows are a separate kind, never folded into AREA. `events: null`
    // means the pull was unverified or absent and writes nothing at all - an
    // empty event list must not render the same as "no incidents".
    for (const event of res.events || []) {
      contents.push({
        ts, kind: 'EVENT', utility: target.utility, adapter: target.adapter, status: 'OK', granularity: 'EVENT', event,
      });
    }
    lines.push(`  ${res.status.padEnd(9)} ${target.utility.padEnd(26)} ${res.detail}`);
  }

  const written = appendRows(contents, { key });
  process.stdout.write(`collected ${targets.length} utility feed(s) at ${ts}\n`);
  for (const l of lines) process.stdout.write(`${l}\n`);
  const nTotals = contents.filter((c) => c.kind === 'TOTAL');
  const okCount = nTotals.filter((c) => c.status === 'OK').length;
  process.stdout.write(`\n${written.length} ledger row(s) appended  head ${headDigest(readLedger())}\n`);
  process.stdout.write(`${okCount} read, ${nTotals.length - okCount} NO_INPUT\n`);
  // NO_INPUT is a recorded inability, not a failure of this process: exiting
  // nonzero would make a storm-time feed outage look like a broken collector
  // and get the schedule disabled exactly when the record matters most.
  if (okCount === 0) {
    process.stderr.write('every feed was unreadable - exiting 1 so a scheduler notices\n');
    process.exit(1);
  }
}

/* ── export ─────────────────────────────────────────────────────────────── */
function exportDataset() {
  const outDir = arg('out', 'record/dataset');
  const v = verify();
  if (!v.ok) {
    process.stderr.write(`${v.errors.join('\n')}\n`);
    die('refusing to export a dataset from a ledger that does not verify');
  }
  const eps = episodes();
  const cov = coverage();
  fs.mkdirSync(outDir, { recursive: true });

  fs.writeFileSync(path.join(outDir, 'episodes.jsonl'), eps.map((e) => JSON.stringify(e)).join('\n') + (eps.length ? '\n' : ''));
  fs.writeFileSync(path.join(outDir, 'coverage.json'), `${JSON.stringify(cov, null, 2)}\n`);
  fs.copyFileSync(LEDGER, path.join(outDir, 'ledger.jsonl'));
  fs.copyFileSync(PUBFILE, path.join(outDir, 'signing-key.pub'));

  const bounded = eps.filter((e) => e.duration_bound === 'BOUNDED');
  const manifest = {
    generated: new Date().toISOString(),
    ledger_rows: v.rows,
    ledger_head: v.head,
    utilities: cov.length,
    utilities_never_read: cov.filter((c) => c.verdict === 'NEVER_READ').map((c) => c.utility),
    episodes_total: eps.length,
    episodes_bounded: bounded.length,
    episodes_unbounded: eps.length - bounded.length,
    episodes_still_open: eps.filter((e) => e.still_open).length,
    episodes_with_unobserved_interior: eps.filter((e) => e.unobserved_interior_ticks.length).length,
    public_key: fs.readFileSync(PUBFILE, 'utf8').trim(),
  };
  fs.writeFileSync(path.join(outDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);

  const L = [
    '# outage-record dataset', '',
    `generated         ${manifest.generated}`,
    `ledger rows       ${v.rows}`,
    `ledger head       ${v.head}`,
    `utilities         ${manifest.utilities}`,
    `episodes          ${manifest.episodes_total}`,
    `  bounded         ${manifest.episodes_bounded}`,
    `  unbounded       ${manifest.episodes_unbounded}  (touch an end of the record)`,
    `  still open      ${manifest.episodes_still_open}`,
    `  with a gap      ${manifest.episodes_with_unobserved_interior}  (an interior interval we could not see)`,
    '',
    'Every figure above is recomputable from ledger.jsonl and signing-key.pub:',
    '', '    node index.cjs verify', '    node index.cjs episodes', '    node index.cjs coverage', '',
    '## Per-utility coverage', '',
  ];
  for (const c of cov) {
    L.push(`${c.verdict.padEnd(11)} ${c.utility.padEnd(26)} ticks ${c.ticks_ok}/${c.ticks}  median gap ${c.median_gap_minutes ?? '-'}m  max gap ${c.max_gap_minutes ?? '-'}m  [${c.granularity || 'unread'}]`);
  }
  L.push('', '## How to read a duration here', '');
  L.push('duration_observed_minutes is a hard LOWER bound: the area carried an');
  L.push('outage at the first and last observation of the episode.');
  L.push('');
  L.push('duration_max_minutes is the widest the episode could have been, from');
  L.push('the last observation that showed the area clear to the first one after');
  L.push('that showed it clear again. It is null, and duration_bound says so,');
  L.push('when the episode touches either end of the record - an outage already');
  L.push('running when collection began has no knowable start.');
  L.push('');
  L.push('unobserved_interior_ticks lists polls inside the episode that failed.');
  L.push('Those intervals are not interpolated and not silently dropped.');
  L.push('');
  L.push('## Granularity', '');
  L.push('AREA rows are a utility county roll-up: a count of outages in that');
  L.push('county, not individually located events. EVENT rows are individual');
  L.push('outages with a location. The two are never summed together.');
  L.push('');
  fs.writeFileSync(path.join(outDir, 'REPORT.md'), L.join('\n'));
  process.stdout.write(`wrote ${outDir}/{manifest.json,REPORT.md,episodes.jsonl,coverage.json,ledger.jsonl,signing-key.pub}\n`);
  process.stdout.write(`${manifest.episodes_total} episode(s), ${manifest.episodes_bounded} bounded\n`);
}

/* ── self-test ──────────────────────────────────────────────────────────── */
function selfTest() {
  const results = [];
  const t = (name, ok, got) => results.push([name, !!ok, got]);
  const tmp = fs.mkdtempSync(path.join(require('os').tmpdir(), 'or-'));
  const pubPath = path.join(tmp, 'k.pub');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }));

  /* canonical form */
  t('canonical ignores key order', ser({ b: 1, a: { d: 2, c: 3 } }) === ser({ a: { c: 3, d: 2 }, b: 1 }));
  t('canonical preserves array order', ser([1, 2]) !== ser([2, 1]));

  /* build a real signed chain in the sandbox */
  const chain = (contents) => {
    let prev = GENESIS;
    return contents.map((c) => {
      const content = { prev, ...c };
      const digest = sha256(ser(content));
      return { ...content, digest, signature: crypto.sign(null, Buffer.from(digest, 'hex'), privateKey).toString('base64') };
    }).map((r, i, all) => { void all; void i; return r; }).map((r) => { prev = r.digest; return r; });
  };
  const relink = (contents) => {
    let prev = GENESIS;
    const out = [];
    for (const c of contents) {
      const content = { prev, ...c };
      const digest = sha256(ser(content));
      out.push({ ...content, digest, signature: crypto.sign(null, Buffer.from(digest, 'hex'), privateKey).toString('base64') });
      prev = digest;
    }
    return out;
  };
  void chain;

  const mkTotal = (ts, status, extra = {}) => ({
    ts, kind: 'TOTAL', utility: 'U', adapter: 'kubra', status, detail: status === 'OK' ? 'read' : 'unreachable', granularity: 'AREA', source_generated: null, total: status === 'OK' ? { customers_affected: 1, customers_served: 10, outage_count: 1 } : null, ...extra,
  });
  const mkArea = (ts, id, cust, etr = null, etrSt = null) => ({
    ts,
    kind: 'AREA',
    utility: 'U',
    adapter: 'kubra',
    status: 'OK',
    granularity: 'AREA',
    area: {
      area_id: id, area_name: id, area_kind: 'county', parent: 'S', customers_affected: cust, customers_served: 100, outage_count: 1, etr, etr_state: etrSt || (etr ? 'PUBLISHED' : 'NONE'), cause: null, lat: 1, lon: 2,
    },
  });
  const write = (file, contents) => {
    const rows = relink(contents);
    fs.writeFileSync(file, `${rows.map((r) => JSON.stringify(r)).join('\n')}\n`);
    return rows;
  };

  const good = path.join(tmp, 'good.jsonl');
  const rows = write(good, [
    mkTotal('2026-12-01T00:00:00.000Z', 'OK'),
    mkTotal('2026-12-01T01:00:00.000Z', 'OK'), mkArea('2026-12-01T01:00:00.000Z', 'A', 5),
    mkTotal('2026-12-01T02:00:00.000Z', 'OK'), mkArea('2026-12-01T02:00:00.000Z', 'A', 9),
    mkTotal('2026-12-01T03:00:00.000Z', 'OK'),
  ]);
  t('a well-formed chain verifies', verify(good, pubPath).ok, JSON.stringify(verify(good, pubPath).errors));

  /* NEGATIVE CONTROL 1 - edit a recorded customer count. */
  const edited = path.join(tmp, 'edited.jsonl');
  const e = JSON.parse(JSON.stringify(rows));
  e[2].area.customers_affected = 5000;
  fs.writeFileSync(edited, `${e.map((r) => JSON.stringify(r)).join('\n')}\n`);
  t('NEG an edited customer count is caught', verify(edited, pubPath).errors.some((x) => /digest mismatch/.test(x)));

  /* NEGATIVE CONTROL 2 - delete a row from the middle. */
  const deleted = path.join(tmp, 'deleted.jsonl');
  const d = JSON.parse(JSON.stringify(rows)); d.splice(2, 1);
  fs.writeFileSync(deleted, `${d.map((r) => JSON.stringify(r)).join('\n')}\n`);
  t('NEG a deleted row breaks the chain', verify(deleted, pubPath).errors.some((x) => /chain expects/.test(x)));

  /* NEGATIVE CONTROL 3 - reorder two rows. */
  const reordered = path.join(tmp, 'reordered.jsonl');
  const ro = JSON.parse(JSON.stringify(rows)); const sw = ro[1]; ro[1] = ro[2]; ro[2] = sw;
  fs.writeFileSync(reordered, `${ro.map((r) => JSON.stringify(r)).join('\n')}\n`);
  t('NEG reordered rows break the chain', verify(reordered, pubPath).errors.some((x) => /chain expects/.test(x)));

  /* NEGATIVE CONTROL 4 - a row signed by a different key. */
  const other = crypto.generateKeyPairSync('ed25519');
  const forged = path.join(tmp, 'forged.jsonl');
  const f = JSON.parse(JSON.stringify(rows));
  f[3].signature = crypto.sign(null, Buffer.from(f[3].digest, 'hex'), other.privateKey).toString('base64');
  fs.writeFileSync(forged, `${f.map((r) => JSON.stringify(r)).join('\n')}\n`);
  t('NEG a foreign signature is rejected', verify(forged, pubPath).errors.some((x) => /does not verify/.test(x)));

  /* NEGATIVE CONTROL 5 - an empty ledger must not verify clean. */
  const empty = path.join(tmp, 'empty.jsonl');
  fs.writeFileSync(empty, '');
  const ev = verify(empty, pubPath);
  t('NEG an empty ledger is NO_INPUT, not a pass', !ev.ok && /NO_INPUT/.test(ev.errors[0]));

  /* episode reconstruction - the bounded case */
  const eps = episodes(good);
  t('one bounded episode is reconstructed', eps.length === 1 && eps[0].duration_bound === 'BOUNDED', JSON.stringify(eps.map((x) => x.duration_bound)));
  t('observed duration is the hard lower bound', eps[0].duration_observed_minutes === 60, eps[0].duration_observed_minutes);
  t('max duration spans clear-to-clear', eps[0].duration_max_minutes === 180, eps[0].duration_max_minutes);
  t('peak customers is the max, not the last', eps[0].peak_customers_affected === 9, eps[0].peak_customers_affected);
  t('bounded episode is not still_open', eps[0].still_open === false);

  /* an outage running at both ends of the record has NO knowable duration */
  const unb = path.join(tmp, 'unb.jsonl');
  write(unb, [
    mkTotal('2026-12-01T00:00:00.000Z', 'OK'), mkArea('2026-12-01T00:00:00.000Z', 'A', 3),
    mkTotal('2026-12-01T01:00:00.000Z', 'OK'), mkArea('2026-12-01T01:00:00.000Z', 'A', 3),
  ]);
  const ue = episodes(unb);
  t('an episode touching both ends is UNBOUNDED_BOTH', ue[0].duration_bound === 'UNBOUNDED_BOTH', ue[0].duration_bound);
  t('an episode open at the end is still_open', ue[0].still_open === true);
  t('UNBOUNDED never fabricates a max duration', ue[0].duration_max_minutes === null, ue[0].duration_max_minutes);

  /* RULE 2 - a NO_INPUT tick must NOT split an episode, and must be listed */
  const gap = path.join(tmp, 'gap.jsonl');
  write(gap, [
    mkTotal('2026-12-01T00:00:00.000Z', 'OK'),
    mkTotal('2026-12-01T01:00:00.000Z', 'OK'), mkArea('2026-12-01T01:00:00.000Z', 'A', 4),
    mkTotal('2026-12-01T02:00:00.000Z', 'NO_INPUT'),
    mkTotal('2026-12-01T03:00:00.000Z', 'OK'), mkArea('2026-12-01T03:00:00.000Z', 'A', 4),
    mkTotal('2026-12-01T04:00:00.000Z', 'OK'),
  ]);
  const ge = episodes(gap);
  t('a NO_INPUT tick does not split an episode', ge.length === 1, ge.length);
  t('the unobserved interior tick is listed', ge[0].unobserved_interior_ticks.length === 1, JSON.stringify(ge[0].unobserved_interior_ticks));
  t('the observation gap is reported', ge[0].max_observation_gap_minutes === 120, ge[0].max_observation_gap_minutes);

  /* an ABSENT tick in the middle MUST split - two separate outages */
  const split = path.join(tmp, 'split.jsonl');
  write(split, [
    mkTotal('2026-12-01T00:00:00.000Z', 'OK'),
    mkTotal('2026-12-01T01:00:00.000Z', 'OK'), mkArea('2026-12-01T01:00:00.000Z', 'A', 4),
    mkTotal('2026-12-01T02:00:00.000Z', 'OK'),
    mkTotal('2026-12-01T03:00:00.000Z', 'OK'), mkArea('2026-12-01T03:00:00.000Z', 'A', 4),
    mkTotal('2026-12-01T04:00:00.000Z', 'OK'),
  ]);
  t('a restored-then-out area is TWO episodes', episodes(split).length === 2, episodes(split).length);

  /* RULE 1 - NEVER_READ must not look like a quiet utility */
  const never = path.join(tmp, 'never.jsonl');
  write(never, [mkTotal('2026-12-01T00:00:00.000Z', 'NO_INPUT'), mkTotal('2026-12-01T01:00:00.000Z', 'NO_INPUT')]);
  const nc = coverage(never);
  t('an all-NO_INPUT utility is NEVER_READ', nc[0].verdict === 'NEVER_READ', nc[0].verdict);
  t('NEVER_READ produces zero episodes, not zero outages', episodes(never).length === 0);
  t('a genuinely quiet utility is COMPLETE, not NEVER_READ', coverage(good)[0].verdict === 'COMPLETE', coverage(good)[0].verdict);
  t('coverage names the NO_INPUT reason', nc[0].no_input_reasons.length === 1, JSON.stringify(nc[0].no_input_reasons));

  /* a tick with AREA rows but no TOTAL row is truncated, not trusted */
  const trunc = path.join(tmp, 'trunc.jsonl');
  write(trunc, [
    mkTotal('2026-12-01T00:00:00.000Z', 'OK'),
    mkArea('2026-12-01T01:00:00.000Z', 'A', 4),
    mkTotal('2026-12-01T02:00:00.000Z', 'OK'),
  ]);
  t('a truncated tick yields no episode', episodes(trunc).length === 0, episodes(trunc).length);

  /* RULE 4 - granularity travels with the data */
  t('granularity is carried onto the episode', eps[0].granularity === 'AREA', eps[0].granularity);


  /* ── ETR accuracy ────────────────────────────────────────────────────────
   * The derived metric. Every control here exists to stop it overstating. */
  const { etrState } = require('./adapters.cjs');
  t('ETR state PUBLISHED on a timestamp', etrState('2026-12-05T04:30:00Z') === 'PUBLISHED');
  t('ETR state NONE on ETR-NULL and on absence', etrState('ETR-NULL') === 'NONE' && etrState(null) === 'NONE');
  t('ETR state EXPIRED on ETR-EXP', etrState('ETR-EXP') === 'EXPIRED', etrState('ETR-EXP'));
  t('ETR an unknown vendor literal SURFACES, not folded into NONE', etrState('ETR-WAT') === 'UNKNOWN_ETR-WAT', etrState('ETR-WAT'));

  /* the feed itself reporting EXPIRED is the strongest evidence of a miss */
  const fx = path.join(tmp, 'etrexp.jsonl');
  write(fx, [
    mkTotal('2026-12-05T01:00:00.000Z', 'OK'),
    mkTotal('2026-12-05T02:00:00.000Z', 'OK'), mkArea('2026-12-05T02:00:00.000Z', 'A', 9, null, 'EXPIRED'),
    mkTotal('2026-12-05T03:00:00.000Z', 'OK'),
  ]);
  const fe = episodes(fx)[0];
  t('NEG ETR the ETR-EXP state ALONE is not MISSED', fe.etr_verdict !== 'MISSED', fe.etr_verdict);
  t('NEG ETR the ETR-EXP state asserts no slip', fe.etr_observed_slip_minutes === null, fe.etr_observed_slip_minutes);
  t('ETR the ETR-EXP state is counted separately', fe.etr_state_lapsed_observations === 1, fe.etr_state_lapsed_observations);
  t('ETR the other vendor states surface rather than vanish',
    (() => { const { etrState } = require('./adapters.cjs'); return etrState('ETR-ASSESSING') === 'UNKNOWN_ETR-ASSESSING' && etrState('ETR-PENDING') === 'UNKNOWN_ETR-PENDING'; })());

  /* restored no later than its own published estimate */
  const fm = path.join(tmp, 'etrmet.jsonl');
  write(fm, [
    mkTotal('2026-12-05T01:00:00.000Z', 'OK'),
    mkTotal('2026-12-05T02:00:00.000Z', 'OK'), mkArea('2026-12-05T02:00:00.000Z', 'A', 9, '2026-12-05T05:00:00Z'),
    mkTotal('2026-12-05T03:00:00.000Z', 'OK'),
  ]);
  const me = episodes(fm)[0];
  t('ETR restored before its estimate is MET', me.etr_verdict === 'MET', me.etr_verdict);
  t('ETR a MET episode claims no slip', me.etr_observed_slip_minutes === null, me.etr_observed_slip_minutes);

  /* observed still out after its own published estimate */
  const fs2 = path.join(tmp, 'etrslip.jsonl');
  write(fs2, [
    mkTotal('2026-12-05T01:00:00.000Z', 'OK'),
    mkTotal('2026-12-05T02:00:00.000Z', 'OK'), mkArea('2026-12-05T02:00:00.000Z', 'A', 9, '2026-12-05T02:30:00Z'),
    mkTotal('2026-12-05T04:00:00.000Z', 'OK'), mkArea('2026-12-05T04:00:00.000Z', 'A', 9, '2026-12-05T02:30:00Z'),
    mkTotal('2026-12-05T05:00:00.000Z', 'OK'),
  ]);
  const se = episodes(fs2)[0];
  t('ETR observed out past its estimate is MISSED', se.etr_verdict === 'MISSED', se.etr_verdict);
  t('ETR slip is measured observation-vs-live-estimate', se.etr_observed_slip_minutes === 90, se.etr_observed_slip_minutes);
  t('ETR the lapse names the estimate it was measured against',
    se.etr_lapse_against_estimate === '2026-12-05T02:30:00Z' && se.etr_lapse_observed_at === '2026-12-05T04:00:00.000Z',
    `${se.etr_lapse_against_estimate} @ ${se.etr_lapse_observed_at}`);

  /* THE REVISION CONTROL. A utility that revises its estimate and then meets
   * the revised one must NOT be MISSED. The prior implementation measured
   * against the first estimate ever published and called this a miss. */
  const frv = path.join(tmp, 'etrrevise.jsonl');
  write(frv, [
    mkTotal('2026-12-05T01:00:00.000Z', 'OK'),
    mkTotal('2026-12-05T02:00:00.000Z', 'OK'), mkArea('2026-12-05T02:00:00.000Z', 'A', 9, '2026-12-05T02:30:00Z'),
    mkTotal('2026-12-05T02:20:00.000Z', 'OK'), mkArea('2026-12-05T02:20:00.000Z', 'A', 9, '2026-12-05T06:00:00Z'),
    mkTotal('2026-12-05T03:00:00.000Z', 'OK'),
  ]);
  const rv = episodes(frv)[0];
  t('NEG ETR a revised-then-met estimate is NOT MISSED', rv.etr_verdict !== 'MISSED', rv.etr_verdict);
  t('NEG ETR a revision produces no fabricated slip', rv.etr_observed_slip_minutes === null, rv.etr_observed_slip_minutes);
  t('ETR revisions are counted', rv.etr_revisions === 2, rv.etr_revisions);

  /* CONSERVATIVE CONTROL - an estimate that passed during an interval we could
   * not see must NOT be counted as a miss. This is the control that keeps the
   * metric honest, so it is the one that matters most. */
  const fp = path.join(tmp, 'etrpend.jsonl');
  write(fp, [
    mkTotal('2026-12-05T01:00:00.000Z', 'OK'),
    mkTotal('2026-12-05T02:00:00.000Z', 'OK'), mkArea('2026-12-05T02:00:00.000Z', 'A', 9, '2026-12-05T02:30:00Z'),
    mkTotal('2026-12-05T03:00:00.000Z', 'NO_INPUT'),
    mkTotal('2026-12-05T04:00:00.000Z', 'OK'),
  ]);
  const pe = episodes(fp)[0];
  t('NEG an estimate passing in an UNSEEN interval is PENDING, not MISSED', pe.etr_verdict === 'PENDING', pe.etr_verdict);
  t('NEG a PENDING episode asserts no slip', pe.etr_observed_slip_minutes === null, pe.etr_observed_slip_minutes);

  /* no estimate ever published */
  const fn = path.join(tmp, 'etrnone.jsonl');
  write(fn, [
    mkTotal('2026-12-05T01:00:00.000Z', 'OK'),
    mkTotal('2026-12-05T02:00:00.000Z', 'OK'), mkArea('2026-12-05T02:00:00.000Z', 'A', 9),
    mkTotal('2026-12-05T03:00:00.000Z', 'OK'),
  ]);
  t('ETR no published estimate is NO_ESTIMATE', episodes(fn)[0].etr_verdict === 'NO_ESTIMATE', episodes(fn)[0].etr_verdict);

  /* scorecard: PENDING and NO_ESTIMATE stay OUT of the denominator */
  t('NEG a rate over an empty denominator is null, never 0', etrScorecard(fn)[0].missed_rate === null, etrScorecard(fn)[0].missed_rate);
  t('ETR scorecard excludes PENDING from decided', etrScorecard(fp)[0].decided === 0 && etrScorecard(fp)[0].pending === 1, JSON.stringify(etrScorecard(fp)[0]));
  t('ETR scorecard rate is missed over decided', etrScorecard(fs2)[0].missed_rate === 1 && etrScorecard(fs2)[0].decided === 1, etrScorecard(fs2)[0].missed_rate);
  t('ETR scorecard counts customers under a missed estimate', etrScorecard(fs2)[0].customers_under_missed_estimate === 9, etrScorecard(fs2)[0].customers_under_missed_estimate);

  /* OBSERVATION, NEVER ACCUSATION - no verdict may characterise conduct */
  const verdicts = [fe, me, se, pe, episodes(fn)[0]].map((x) => x.etr_verdict);
  t('ETR no verdict characterises conduct', verdicts.every((v) => ['MET', 'MISSED', 'NO_ESTIMATE', 'PENDING'].includes(v)), verdicts.join(','));
  // Scoped to the verdict VOCABULARY, not the whole source: an earlier version
  // of this control grepped the file and tripped on the word "failure" inside a
  // comment. A check that fires on prose is a worse instrument than no check.
  t('ETR the verdict vocabulary is closed and non-accusatory', (() => {
    const allowed = new Set(['MET', 'MISSED', 'NO_ESTIMATE', 'PENDING']);
    const emitted = new Set([fe, me, se, pe, episodes(fn)[0]].map((x) => x.etr_verdict));
    const banned = /violation|negligen|fraud|misled|deceiv|lied/i;
    return [...emitted].every((v) => allowed.has(v) && !banned.test(v));
  })());


  /* ── anchoring ───────────────────────────────────────────────────────────
   * The anchor exists to answer "you could have written this yesterday".
   * These controls are what make that answer hold. */
  const aOrigLedger = process.env.OR_LEDGER;
  const aOrigKey = process.env.OR_KEY;
  const aOrigPub = process.env.OR_PUB;
  const aOrigAnch = process.env.OR_ANCHORS;
  const anchSelfTest = () => {
    const sub = path.join(tmp, 'anch');
    fs.mkdirSync(sub, { recursive: true });
    const led = path.join(sub, 'l.jsonl');
    const kp = path.join(sub, 'k.pem');
    const pp = path.join(sub, 'k.pub');
    const an = path.join(sub, 'a.jsonl');
    fs.writeFileSync(kp, privateKey.export({ type: 'pkcs8', format: 'pem' }));
    fs.writeFileSync(pp, publicKey.export({ type: 'spki', format: 'pem' }));
    fs.copyFileSync(good, led);
    const run = (args) => {
      const r = require('child_process').spawnSync(process.execPath, [__filename, ...args], {
        env: {
          ...process.env, OR_LEDGER: led, OR_KEY: kp, OR_PUB: pp, OR_ANCHORS: an,
        },
        encoding: 'utf8',
      });
      return { code: r.status, out: r.stdout, err: r.stderr };
    };
    const a1 = run(['anchor']);
    t('ANCHOR a first anchor is written', a1.code === 0 && fs.existsSync(an), a1.err);
    const a2 = run(['anchor']);
    t('ANCHOR a second anchor chains to the first', a2.code === 0 && anchorStore(an).length === 2);
    t('ANCHOR the anchor chain verifies', run(['anchor', '--verify']).code === 0);
    const st = anchorStore(an);
    t('ANCHOR anchor 2 points at anchor 1', st[1].prev_anchor === st[0].anchor_digest);
    t('ANCHOR anchor 1 points at genesis', st[0].prev_anchor === GENESIS);
    t('ANCHOR the anchor records the ledger head', st[0].head === verify(led, pp).head);

    /* NEG: edit an anchor */
    const bad = st.map((r) => ({ ...r }));
    bad[0].rows = 999;
    fs.writeFileSync(an, `${bad.map((r) => JSON.stringify(r)).join('\n')}\n`);
    t('NEG an edited anchor is rejected', run(['anchor', '--verify']).code !== 0);

    /* NEG: drop an anchor from the middle */
    fs.writeFileSync(an, `${JSON.stringify(st[1])}\n`);
    t('NEG a dropped anchor is rejected', run(['anchor', '--verify']).code !== 0);

    /* NEG: a truncated ledger must be REFUSED a new anchor. This is the
     * control that makes a rewritten history impossible to launder: once
     * N rows are anchored, the tool will not anchor fewer than N. */
    fs.writeFileSync(an, `${st.map((r) => JSON.stringify(r)).join('\n')}\n`);
    const full = fs.readFileSync(led, 'utf8').split('\n').filter(Boolean);
    fs.writeFileSync(led, `${full.slice(0, 2).join('\n')}\n`);
    const shrunk = run(['anchor']);
    t('NEG anchoring a SHRUNK ledger is refused', shrunk.code !== 0 && /rows were removed/.test(shrunk.err), shrunk.err.trim().slice(0, 80));

    /* NEG: a ledger that does not verify cannot be anchored at all */
    fs.writeFileSync(led, `${full.join('\n')}\n`);
    const tamp = full.slice();
    const tr = JSON.parse(tamp[1]); tr.detail = 'x'; tamp[1] = JSON.stringify(tr);
    fs.writeFileSync(led, `${tamp.join('\n')}\n`);
    const badLed = run(['anchor']);
    t('NEG anchoring a TAMPERED ledger is refused', badLed.code !== 0 && /does not verify/.test(badLed.err), badLed.err.trim().slice(0, 80));

    /* an empty anchor store is NO_INPUT, never a clean pass */
    fs.writeFileSync(an, '');
    const ev2 = verifyAnchors(an, pp);
    t('NEG no anchors is NO_INPUT, not verified', !ev2.ok && /NO_INPUT/.test(ev2.errors[0]));
  };
  anchSelfTest();
  process.env.OR_LEDGER = aOrigLedger; process.env.OR_KEY = aOrigKey;
  process.env.OR_PUB = aOrigPub; process.env.OR_ANCHORS = aOrigAnch;


  /* ── the publication gate ────────────────────────────────────────────────
   * These are the controls that let this project touch the accountability
   * angle at all. Each one must REFUSE, not warn. */
  const gcap = path.join(tmp, 'gate-cap.jsonl');
  const mkTot2 = (ts, extra) => ({ ...mkTotal(ts, 'OK'), ...extra });
  write(gcap, [
    mkTot2('2026-12-05T01:00:00.000Z', { override_permissions: { customers_affected_override_enabled: true, etr_override_enabled: false }, overwritten_this_generation: { customers_affected_overwritten: false, etr_overwritten: false }, publish: { page_mode: 'BLUESKY', pause_publish: false } }),
    mkTot2('2026-12-05T02:00:00.000Z', { override_permissions: { customers_affected_override_enabled: true, etr_override_enabled: false }, overwritten_this_generation: { customers_affected_overwritten: false, etr_overwritten: false }, publish: { page_mode: 'BLUESKY', pause_publish: false } }),
  ]);
  const fc = findings(gcap);
  t('NEG GATE an enabled capability alone does NOT publish an overwrite claim',
    !fc.published.some((x) => x.claim === 'overwritten_public_figure'), JSON.stringify(fc.published.map((x) => x.claim)));
  t('GATE the withheld overwrite claim names its reason and the capability',
    fc.withheld.some((x) => x.claim === 'overwritten_public_figure' && /NOT evidence/.test(x.reason) && x.capability_enabled_on.includes('U')));
  t('GATE the capability IS published, labelled NOT A FINDING',
    fc.published.some((x) => x.claim === 'override_capability_enabled' && /NOT A FINDING/.test(x.text)));
  t('NEG GATE a single page mode publishes no transition',
    !fc.published.some((x) => x.claim === 'page_mode_transition'));

  /* a real overwrite event DOES publish */
  const gev = path.join(tmp, 'gate-ev.jsonl');
  write(gev, [
    mkTot2('2026-12-05T01:00:00.000Z', { overwritten_this_generation: { customers_affected_overwritten: true, etr_overwritten: false }, publish: { page_mode: 'STORM', pause_publish: true } }),
    mkTot2('2026-12-05T02:00:00.000Z', { overwritten_this_generation: { customers_affected_overwritten: false, etr_overwritten: false }, publish: { page_mode: 'BLUESKY', pause_publish: false } }),
  ]);
  const fv = findings(gev);
  t('GATE a recorded overwrite flag DOES publish', fv.published.some((x) => x.claim === 'overwritten_public_figure'));
  t('GATE a recorded pause DOES publish', fv.published.some((x) => x.claim === 'map_publication_paused'));
  t('GATE a real page-mode transition publishes', fv.published.some((x) => x.claim === 'page_mode_transition'));

  /* a rate on a thin denominator is REFUSED, the count is not */
  const fr = findings(fs2);
  t('NEG GATE a rate on a thin denominator is withheld',
    !fr.published.some((x) => x.claim === 'etr_missed_rate')
    && fr.withheld.some((x) => x.claim === 'etr_missed_rate' && /COUNT is published/.test(x.reason)));
  t('GATE thresholds are explicit and non-trivial', GATE.min_decided_for_rate >= 20 && GATE.min_span_hours_for_rate >= 168);

  /* conduct vocabulary can never reach a published line */
  t('NEG GATE conduct vocabulary is detected', GATE.banned.test('the utility falsified its figure') && GATE.banned.test('a violation occurred'));
  t('GATE ordinary wording is not caught', !GATE.banned.test('the published estimate was not met'));
  t('GATE no live published claim contains conduct vocabulary',
    findings(gev).gate_violations.length === 0 && findings(gcap).gate_violations.length === 0);

  /* an unread utility must always surface */
  t('GATE a NEVER_READ utility is always published', findings(never).published.some((x) => x.claim === 'never_read'));

  /* adapter contract: NO_INPUT carries a null area list, never [] */
  const { noInput, parseBootstrap, flattenKubraAreas } = require('./adapters.cjs');
  const ni = noInput('x');
  t('ADAPTER NO_INPUT has areas null, not empty', ni.areas === null && ni.total === null);
  t('ADAPTER bootstrap parse finds ids', (() => {
    const b = parseBootstrap("instanceId: '9c691bb6-767e-4532-b00e-286ac9adc223', viewId: '38b5394c-8bca-4dfd-ac59-b321615446bd'");
    return b && b.instanceId === '9c691bb6-767e-4532-b00e-286ac9adc223' && b.viewId === '38b5394c-8bca-4dfd-ac59-b321615446bd';
  })());
  t('ADAPTER bootstrap parse refuses a non-StormCenter page', parseBootstrap('<html>hello</html>') === null);
  t('ADAPTER quiet counties are dropped, outage counties kept', (() => {
    const o = [];
    flattenKubraAreas([
      { key: 'geopolitical', name: 'S', cust_a: { val: 4 }, cust_s: 100, n_out: 1, areas: [{ key: 'county', name: 'C1', cust_a: { val: 4 }, cust_s: 10, n_out: 1 }, { key: 'county', name: 'C2', cust_a: { val: 0 }, cust_s: 10, n_out: 0 }] },
    ], null, o);
    return o.length === 2 && o.some((x) => x.area_name === 'C1') && !o.some((x) => x.area_name === 'C2');
  })());
  t('ADAPTER ETR-NULL is not stored as a timestamp', (() => {
    const o = [];
    flattenKubraAreas([{ key: 'county', name: 'C', cust_a: { val: 1 }, cust_s: 5, n_out: 1, etr: 'ETR-NULL' }], null, o);
    return o[0].etr === null;
  })());

  /* ── the cluster-tile EVENT layer ─────────────────────────────────────── */
  const AD = require('./adapters.cjs');

  /* The quadkey is pinned to a tile the BROWSER actually requested on the live
   * Dominion map, not to our own arithmetic. If this fails, the projection is
   * wrong and every tile URL built from it is wrong. */
  t('EVENT quadkey matches a browser-observed tile', AD.quadkeyFor(37.0086, -76.4767, 7) === '0320102');
  t('EVENT deeper zoom extends the same quadkey', AD.quadkeyFor(37.0086, -76.4767, 9).startsWith('0320102'));
  t('EVENT shard is the last three chars REVERSED', AD.quadkeyShard('0320102') === '201');
  /* ⚠️ THE LEVEL IS PER-DEPLOYMENT. Hard-coding it 404s on most of the fleet.
   * These two strings are real configuration payloads from two utilities that
   * disagree, which is the whole reason it is read instead of assumed. */
  t('EVENT cluster level is read from the deployment configuration',
    AD.clusterLevelFromConfig('{"cluster":{"title":"info-box-title-cluster-3-cluster"}}') === 'cluster-3'
    && AD.clusterLevelFromConfig('{"cluster":{"title":"info-box-title-cluster-1-cluster"}}') === 'cluster-1');
  t('NEG EVENT a configuration naming no level yields null, not a default',
    AD.clusterLevelFromConfig('{"cluster":null}') === null && AD.clusterLevelFromConfig(null) === null);

  /* The polyline decode is pinned to a real tile payload: this exact string was
   * served by Dominion and must land in Chesapeake VA, not in the ocean. */
  t('EVENT polyline decodes to the observed location', (() => {
    const p = AD.decodePolyline('u{t_F|ffqM')[0];
    return Math.abs(p[0] - 36.81227) < 1e-5 && Math.abs(p[1] + 76.38655) < 1e-5;
  })());

  t('EVENT a clustered item is NOT counted as an incident', (() => {
    const rows = AD.tileToEvents({
      file_data: [
        { id: '7-0', desc: { n_out: 3, cust_a: { val: 3 }, inc_id: null, cluster: true, etr: 'ETR-NULL' }, geom: { p: ['u{t_F|ffqM'] } },
        { id: '9-0', desc: { n_out: 1, cust_a: { val: 1 }, inc_id: '40058765', cluster: false, etr: 'ETR-NULL', crew_status: { orig: 'Working' }, cause: { orig: 'Power Line Damaged' }, etrRange: 'Today at 7:00 PM - 10:00 PM' } },
      ],
    }, '0320102');
    return rows.length === 2 && rows[0].clustered === true && rows[0].incident_id === null
      && rows[1].clustered === false && rows[1].incident_id === '40058765'
      && rows[1].crew_status === 'Working' && rows[1].cause === 'Power Line Damaged';
  })());

  /* THE DISCLOSURE-PARITY FIELD. etr and etr_range are observed disagreeing on
   * the same incident. Deriving either from the other would destroy the finding,
   * so this test fails the build if they are ever collapsed. */
  t('EVENT etr_range is stored separately from etr and they may disagree', (() => {
    const r = AD.tileToEvents({
      file_data: [{ id: '9-8', desc: { inc_id: '40059051', cluster: false, etr: 'ETR-NULL', etrRange: 'Today at 7:00 PM - 10:00 PM' } }],
    }, 'q')[0];
    return r.etr === null && r.etr_state === 'NONE' && r.etr_range === 'Today at 7:00 PM - 10:00 PM';
  })());

  /* ⚠️ THE FALSE-ZERO CONTROL FOR A 404. An absent tile and a wrong path both
   * return 404. Until one 200 is seen, the pull must be UNVERIFIED_PATH with a
   * null event list - never an empty list, which would read as "no incidents". */
  t('NEG EVENT an all-404 pull is UNVERIFIED_PATH with events null, not []', (() => {
    const ev = AD.kubraEvents({
      bucket: 'https://127.0.0.1:1',
      clusterTmpl: 'cluster-data/{qkh}/L/I',
      areas: [{ bbox: [-76.5, 37.0, -76.4, 37.1] }],
      mapUrl: null,
      zoom: 9,
      tileCap: 2,
      level: 'cluster-1',
    });
    return ev.events === null && ev.coverage.status === 'UNVERIFIED_PATH'
      && ev.coverage.path_verified === false && /NOT a claim/.test(ev.coverage.detail);
  })());

  t('NEG EVENT a deployment with no cluster template is NO_CLUSTER_TEMPLATE, not zero', (() => {
    const ev = AD.kubraEvents({ bucket: 'x', clusterTmpl: null, areas: [{ bbox: [0, 0, 1, 1] }] });
    return ev.events === null && ev.coverage.status === 'NO_CLUSTER_TEMPLATE';
  })());

  t('NEG EVENT an area with no bbox is counted, never silently skipped', (() => {
    const ev = AD.kubraEvents({ bucket: 'x', clusterTmpl: 'cluster-data/{qkh}/L/I', areas: [{ bbox: null }] });
    return ev.coverage.areas_without_bbox === 1 && ev.events === null;
  })());

  /* ⚠️ A deployment that publishes outage items with no incident id must not
   * render as "no incidents" - Oncor and Georgia Power do exactly this. */
  t('NEG EVENT items with no incident id are CLUSTERED_ONLY, never 0 incidents OK', (() => {
    const rows = AD.tileToEvents({
      file_data: [{ id: '9-0', desc: { n_out: 3, cust_a: { val: 3 }, inc_id: null, cluster: true } }],
    }, 'q');
    return rows.length === 1 && rows[0].clustered === true && rows[0].incident_id === null;
  })());

  t('EVENT a capped enumeration reports the tiles it did not take', (() => {
    const r = AD.quadkeysForBbox([-80, 36, -75, 40], 9, 3);
    return r.keys.length === 3 && r.capped > 0;
  })());

  t('NEG EVENT a malformed bbox enumerates nothing rather than guessing', (() => {
    const a = AD.quadkeysForBbox(null, 9, 10);
    const b = AD.quadkeysForBbox(['x', 'y', 'z', 'w'], 9, 10);
    return a.keys.length === 0 && b.keys.length === 0;
  })());

  fs.rmSync(tmp, { recursive: true, force: true });
  const failed = results.filter(([, ok]) => !ok);
  for (const [name, ok, got] of results) {
    process.stdout.write(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `   got=${got}`}\n`);
  }
  process.stdout.write(`\n${results.length - failed.length}/${results.length} self-tests passed`
    + ` (${results.filter(([n]) => n.startsWith('NEG')).length} negative controls)\n`);
  process.exit(failed.length ? 1 : 0);
}

/* ── main ───────────────────────────────────────────────────────────────── */
async function main() {
  if (process.argv.includes('--self-test')) return selfTest();
  const cmd = process.argv[2];
  if (cmd === 'init') {
    initKey(process.argv.includes('--force'));
    process.stdout.write(`wrote ${KEYFILE} (mode 600) and ${PUBFILE}\nCommit the .pub. Never commit the .pem.\n`);
    return;
  }
  if (cmd === 'collect') return collect();
  if (cmd === 'verify') {
    const v = verify();
    if (!v.ok) { process.stderr.write(`${v.errors.join('\n')}\n`); process.exit(1); }
    process.stdout.write(`chain verified  ${v.rows} rows  head ${v.head}\n`);
    return;
  }
  if (cmd === 'episodes') {
    const eps = episodes(LEDGER, arg('utility', null));
    if (!eps.length) {
      const cov = coverage();
      const never = cov.filter((c) => c.verdict === 'NEVER_READ');
      die(`no episodes in the record${never.length ? ` - ${never.length} utility(ies) were NEVER_READ, which is not the same as no outages` : ''}`);
    }
    const min = Number(arg('min-customers', '0'));
    process.stdout.write('first_seen            dur_obs  dur_max  cust  utility                    area\n');
    for (const e of eps.filter((x) => (x.peak_customers_affected || 0) >= min).slice(0, Number(arg('limit', '40')))) {
      const dmax = e.duration_max_minutes === null ? e.duration_bound.replace('UNBOUNDED_', 'UNB_') : `${e.duration_max_minutes}m`;
      process.stdout.write(`${e.first_seen.slice(0, 16)}  ${String(`${e.duration_observed_minutes}m`).padStart(7)}  ${String(dmax).padStart(7)}  ${String(e.peak_customers_affected).padStart(4)}  ${e.utility.slice(0, 25).padEnd(25)}  ${String(e.area_name).slice(0, 24)}${e.unobserved_interior_ticks.length ? `  [${e.unobserved_interior_ticks.length} unobserved]` : ''}\n`);
    }
    return;
  }
  if (cmd === 'incidents') {
    const inc = incidents(LEDGER, arg('utility', null));
    if (!inc.rows.length) {
      die(`no EVENT rows in the record${inc.clustered_only.length
        ? ` - ${inc.clustered_only.length} utility(ies) published clustered items with NO incident id,`
          + ' which is an absence of incident IDENTITY, not an absence of incidents'
        : ''}`);
    }
    process.stdout.write('PER-INCIDENT, keyed on the utility\'s OWN incident id.\n');
    process.stdout.write('dur_obs is a hard LOWER bound: first to last tick that\n');
    process.stdout.write('carried this id. An id seen once has dur_obs 0 and is not\n');
    process.stdout.write('a claim that it lasted no time.\n\n');
    process.stdout.write('incident   dur_obs ticks cust  crew_status          cause                     utility\n');
    for (const r of inc.rows.slice(0, Number(arg('limit', '40')))) {
      process.stdout.write(`${String(r.incident_id).slice(0, 10).padEnd(10)} ${String(`${r.duration_observed_minutes}m`).padStart(7)}`
        + ` ${String(r.ticks).padStart(5)} ${String(r.peak_customers_affected ?? '-').padStart(4)}`
        + `  ${String(r.last_crew_status || '-').slice(0, 20).padEnd(20)}`
        + ` ${String(r.last_cause || '-').slice(0, 25).padEnd(25)} ${r.utility.slice(0, 22)}\n`);
    }
    if (inc.etr_disagreements.length) {
      process.stdout.write(`\nETR DISCLOSURE PARITY - ${inc.etr_disagreements.length} incident(s) where the\n`);
      process.stdout.write('structured estimate field and the customer-facing window string\n');
      process.stdout.write('did not agree. Both are recorded as published; neither is derived.\n');
      for (const d of inc.etr_disagreements.slice(0, 10)) {
        process.stdout.write(`  ${d.utility.slice(0, 20).padEnd(20)} ${String(d.incident_id).padEnd(10)}`
          + ` etr_state=${String(d.etr_state).padEnd(8)} etr_range="${String(d.etr_range).slice(0, 34)}"\n`);
      }
    }
    for (const c of inc.clustered_only) {
      process.stdout.write(`\n! ${c} published clustered items with NO incident id - identity absent, not incidents\n`);
    }
    return;
  }
  if (cmd === 'coverage') {
    const cov = coverage(LEDGER, arg('days', null) ? Number(arg('days')) : null);
    if (!cov.length) die('no ticks in the record - that is NO_INPUT, not full coverage');
    for (const c of cov) {
      process.stdout.write(`${c.verdict.padEnd(11)} ${c.utility.padEnd(26)} ${String(c.ticks_ok).padStart(4)}/${String(c.ticks).padEnd(4)} ticks  median ${String(c.median_gap_minutes ?? '-').padStart(4)}m  max ${String(c.max_gap_minutes ?? '-').padStart(5)}m  ${c.granularity || 'unread'}\n`);
      for (const r of c.no_input_reasons) process.stdout.write(`                                        ! ${r}\n`);
    }
    return;
  }
  if (cmd === 'etr') {
    const sc = etrScorecard();
    if (!sc.length) die('no episodes in the record - no ETR outcome can be computed');
    process.stdout.write('PUBLISHED RESTORATION ESTIMATE vs OBSERVED RESTORATION\n');
    process.stdout.write('Observation only. MISSED is asserted only from a positive\n');
    process.stdout.write('observation; unproven cases are PENDING and are excluded\n');
    process.stdout.write('from the denominator.\n\n');
    process.stdout.write('utility                     eps  decided  met  miss  rate  expState  medSlip  custMissed\n');
    for (const u of sc) {
      process.stdout.write(`${u.utility.slice(0, 25).padEnd(25)} ${String(u.episodes).padStart(5)} ${String(u.decided).padStart(8)} ${String(u.met).padStart(4)} ${String(u.missed).padStart(5)} ${String(u.missed_rate === null ? '-' : u.missed_rate).padStart(5)} ${String(u.state_lapsed_episodes).padStart(8)} ${String(u.median_observed_slip_minutes ?? '-').padStart(8)} ${String(u.customers_under_missed_estimate).padStart(11)}\n`);
      for (const x of u.unrecognised_etr_states) process.stdout.write(`    ! unrecognised ETR state: ${x}\n`);
    }
    return;
  }
  if (cmd === 'findings') {
    const f = findings();
    if (f.gate_violations.length) {
      process.stderr.write(`GATE: ${f.gate_violations.length} rendered claim(s) contain conduct vocabulary\n`);
      process.exit(1);
    }
    process.stdout.write(`record span ${f.span_hours}h over ${f.ticks} tick(s)\n\n`);
    process.stdout.write(`PUBLISHABLE (${f.published.length})\n`);
    for (const p of f.published) {
      process.stdout.write(`  [${p.claim}]\n    ${p.text}\n`);
      if (p.utilities) process.stdout.write(`    ${p.utilities.join(', ')}\n`);
      process.stdout.write(`    recompute: ${p.recompute}\n`);
    }
    process.stdout.write(`\nWITHHELD (${f.withheld.length}) - named, never silently dropped\n`);
    for (const w of f.withheld) {
      process.stdout.write(`  [${w.claim}${w.utility ? ' ' + w.utility : ''}]\n    ${w.reason}\n`);
      if (w.capability_enabled_on && w.capability_enabled_on.length) process.stdout.write(`    capability enabled on: ${w.capability_enabled_on.join(', ')}\n`);
    }
    return;
  }
  if (cmd === 'export') return exportDataset();
  if (cmd === 'anchor') {
    if (process.argv.includes('--verify')) {
      const a = verifyAnchors();
      if (!a.ok) { process.stderr.write(`${a.errors.join('\n')}\n`); process.exit(1); }
      const store = anchorStore();
      process.stdout.write(`${a.anchors} anchor(s) verified, chained, monotonic\n`);
      process.stdout.write(`first  ${store[0].anchored_at}  ${store[0].rows} rows\n`);
      process.stdout.write(`last   ${store[store.length - 1].anchored_at}  ${store[store.length - 1].rows} rows\n`);
      process.stdout.write('An anchor proves the record held exactly those rows no later than the\n');
      process.stdout.write('moment a third party timestamped the commit carrying it. It does not\n');
      process.stdout.write('prove the observations were accurate - the provenance block names the\n');
      process.stdout.write('vendor URL for that, and anyone can poll it themselves.\n');
      return;
    }
    const row = writeAnchor({ note: arg('note', null) });
    process.stdout.write(`${JSON.stringify(row)}\n`);
    process.stdout.write(`\nanchor ${row.seq} written to ${ANCHORS}\n`);
    process.stdout.write('Commit it. The third-party timestamp is the commit, not this file.\n');
    return;
  }
  die('usage: init | collect | verify | episodes | etr | coverage | findings | export | anchor [--verify] | --self-test');
}

module.exports = {
  canonical, ser, sha256, rowDigest, verify, readLedger, episodes, coverage, etrAccuracy, etrScorecard, writeAnchor, verifyAnchors, anchorStore, findings, GATE, GENESIS,
};

if (require.main === module) main().catch((err) => die(err.stack || String(err)));
