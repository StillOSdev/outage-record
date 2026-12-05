#!/usr/bin/env node
'use strict';
/**
 * outage_vendor_census.cjs - WHO RUNS WHOSE OUTAGE MAP.
 *
 * Why this exists: the outage-record handoff
 * (state/handoffs/outage-record-2026-12-05.md) claimed "2 of 3 readable
 * pages were KUBRA StormCenter, so one adapter generalizes nationally".
 * 2 of 3 is directional, NOT a census. This instrument produces the
 * denominator before any coverage claim goes in a public README.
 *
 * FALSE-ZERO LAW: a page we could not read is UNREADABLE with the HTTP
 * reason. It is never counted as "not Kubra". Those are different facts.
 *
 * Candidate provenance is recorded per row:
 *   KNOWN   - outage map hostname observed previously / published by the
 *             utility on its own site.
 *   PATTERN - a guess from the outagemap.<domain> / outage.<domain>
 *             convention. A 404 on a PATTERN row says nothing about the
 *             utility; it says our guess was wrong.
 *
 * Output: state/outage-clock/vendor-census.json  (overwritten; this is a
 * point-in-time census, not an append-only series - the series lives in
 * srp-outages.jsonl and the outage-record log.)
 */

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const OUT_DIR = __dirname;
const OUT_FILE = path.join(OUT_DIR, 'vendor-census.json');
const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';

// Vendor fingerprints. Each is a literal string that must appear in the
// fetched HTML (or in a URL it redirected to). Ordered: first match wins,
// so the most specific markers come first.
const FINGERPRINTS = [
  ['kubra_stormcenter', ['kubra.io', 'BOOTSTRAP_CONFIG', 'stormcenter', 'KUBRA']],
  ['oracle_nms',        ['oracle-nms', 'NMSOutage', 'oracleoutage']],
  ['esri_arcgis',       ['arcgis.com', 'ArcGIS', 'esri.com']],
  ['macrosoft',         ['macrosoftinc', 'MacrosoftOutage']],
  ['datacapable',       ['datacapable', 'data-capable']],
  ['mapbox',            ['api.mapbox.com', 'mapbox-gl']],
  ['google_maps',       ['maps.googleapis.com']],
];

// ---------------------------------------------------------------------------
// CANDIDATES. utility, service state(s), outage map URL, provenance.
// ---------------------------------------------------------------------------
const CANDIDATES = [
  ['Dominion Energy VA',     'VA,NC',  'https://outagemap.dominionenergy.com/',              'KNOWN'],
  ['Georgia Power',          'GA',     'https://outagemap.georgiapower.com/',                'KNOWN'],
  ['Salt River Project',     'AZ',     'https://myaccount.srpnet.com/power/outages/map',     'KNOWN'],
  ['Arizona Public Service', 'AZ',     'https://www.aps.com/en/Outages/Outage-Map',          'KNOWN'],
  ['Alabama Power',          'AL',     'https://outagemap.alabamapower.com/',                'PATTERN'],
  ['Mississippi Power',      'MS',     'https://outagemap.mississippipower.com/',            'PATTERN'],
  ['Duke Energy',            'NC,SC',  'https://outagemap.duke-energy.com/',                 'KNOWN'],
  ['Florida Power & Light',  'FL',     'https://www.fpl.com/outage/map.html',                'KNOWN'],
  ['Tampa Electric',         'FL',     'https://outage.tampaelectric.com/',                  'PATTERN'],
  ['Duke Energy Florida',    'FL',     'https://outagemap.duke-energyflorida.com/',          'PATTERN'],
  ['Consumers Energy',       'MI',     'https://www.consumersenergy.com/outage-center/outage-map', 'KNOWN'],
  ['DTE Energy',             'MI',     'https://outage.dteenergy.com/',                      'KNOWN'],
  ['Commonwealth Edison',    'IL',     'https://www.comed.com/outage-map',                   'KNOWN'],
  ['Ameren Illinois',        'IL',     'https://outagemap.ameren.com/',                      'PATTERN'],
  ['Xcel Energy',            'MN,CO',  'https://www.xcelenergy.com/outages',                 'KNOWN'],
  ['PG&E',                   'CA',     'https://pgealerts.alerts.pge.com/outage-center/',    'KNOWN'],
  ['Southern California Edison','CA',  'https://www.sce.com/outage-center/outage-information','KNOWN'],
  ['San Diego Gas & Electric','CA',    'https://www.sdge.com/residential/customer-service/outage-center/outage-map','KNOWN'],
  ['Public Service E&G',     'NJ',     'https://nj.myaccount.pseg.com/outagecenter',         'KNOWN'],
  ['Con Edison',             'NY',     'https://apps.coned.com/stormcenter_external/default.html','KNOWN'],
  ['National Grid NY',       'NY,MA',  'https://outagemap.nationalgridus.com/',              'PATTERN'],
  ['Eversource',             'CT,MA',  'https://outagemap.eversource.com/',                  'PATTERN'],
  ['PPL Electric',           'PA',     'https://outagemap.pplelectric.com/',                 'PATTERN'],
  ['PECO',                   'PA',     'https://www.peco.com/outage-map',                    'KNOWN'],
  ['FirstEnergy',            'OH,PA',  'https://outages.firstenergycorp.com/',               'KNOWN'],
  ['AEP Ohio',               'OH',     'https://outagemap.aepohio.com/',                     'PATTERN'],
  ['AEP Texas',              'TX',     'https://outagemap.aeptexas.com/',                    'PATTERN'],
  ['Oncor',                  'TX',     'https://stormcenter.oncor.com/',                     'KNOWN'],
  ['CenterPoint Energy',     'TX',     'https://tracker.centerpointenergy.com/',             'KNOWN'],
  ['Austin Energy',          'TX',     'https://outagemap.austinenergy.com/',                'PATTERN'],
  ['CPS Energy',             'TX',     'https://outagemap.cpsenergy.com/',                   'PATTERN'],
  ['Entergy',                'LA,AR',  'https://www.entergy.com/outages/',                   'KNOWN'],
  ['Oklahoma Gas & Electric','OK',     'https://www.oge.com/outages',                        'KNOWN'],
  ['Evergy',                 'KS,MO',  'https://outagemap.evergy.com/',                      'PATTERN'],
  ['Puget Sound Energy',     'WA',     'https://www.pse.com/outage/outage-map',              'KNOWN'],
  ['Portland General',       'OR',     'https://portlandgeneral.com/outages/outage-map',     'KNOWN'],
  ['Pacific Power',          'OR,UT',  'https://outagemap.pacificpower.net/',                'PATTERN'],
  ['Rocky Mountain Power',   'UT,WY',  'https://outagemap.rockymountainpower.net/',          'PATTERN'],
  ['NV Energy',              'NV',     'https://www.nvenergy.com/outages',                   'KNOWN'],
  ['Tucson Electric Power',  'AZ',     'https://outagemap.tep.com/',                         'PATTERN'],
  ['Baltimore Gas & Electric','MD',    'https://www.bge.com/outage-map',                     'KNOWN'],
  ['Pepco',                  'DC,MD',  'https://www.pepco.com/outage-map',                   'KNOWN'],
  ['Dominion Energy SC',     'SC',     'https://outagemap.dominionenergysc.com/',            'PATTERN'],
  ['Santee Cooper',          'SC',     'https://outagemap.santeecooper.com/',                'PATTERN'],
  ['Tennessee Valley Auth',  'TN',     'https://www.tva.com/power-outages',                  'PATTERN'],
  ['Nashville Electric',     'TN',     'https://outagemap.nespower.com/',                    'PATTERN'],
  ['Appalachian Power',      'WV,VA',  'https://outagemap.appalachianpower.com/',            'PATTERN'],
  ['Louisville G&E',         'KY',     'https://outagemap.lge-ku.com/',                      'PATTERN'],
  ['Alliant Energy',         'IA,WI',  'https://outagemap.alliantenergy.com/',               'PATTERN'],
  ['We Energies',            'WI',     'https://www.we-energies.com/outages/outage-map',     'KNOWN'],
  ['MidAmerican Energy',     'IA',     'https://outagemap.midamericanenergy.com/',           'PATTERN'],
  ['Omaha Public Power',     'NE',     'https://outagemap.oppd.com/',                        'PATTERN'],
  ['Hawaiian Electric',      'HI',     'https://www.hawaiianelectric.com/outage-center',     'KNOWN'],
  ['Green Mountain Power',   'VT',     'https://outages.greenmountainpower.com/',            'PATTERN'],
  ['Central Maine Power',    'ME',     'https://www.cmpco.com/outages',                      'PATTERN'],
  ['Public Service NM',      'NM',     'https://www.pnm.com/outage-center',                  'PATTERN'],
  ['JEA',                    'FL',     'https://outagemap.jea.com/',                         'PATTERN'],
  ['Seminole Electric',      'FL',     'https://outagemap.seminole-electric.com/',           'PATTERN'],
  ['Cleco',                  'LA',     'https://outagemap.cleco.com/',                       'PATTERN'],
  ['Southwestern Electric',  'AR,TX',  'https://outagemap.swepco.com/',                      'PATTERN'],
];

function fetchPage(url) {
  // curl, not fetch: measured on this box, node fetch fails against SRP
  // and several utility WAFs that curl clears.
  const args = [
    '-sS', '-L', '--max-redirs', '5',
    '--max-time', '25',
    '-A', UA,
    '-H', 'Accept: text/html,application/xhtml+xml',
    '-w', '\n@@HTTP@@%{http_code}@@URL@@%{url_effective}@@',
    url,
  ];
  try {
    const out = execFileSync('curl', args, {
      encoding: 'utf8', maxBuffer: 12 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
    const m = out.match(/\n@@HTTP@@(\d+)@@URL@@([^@]*)@@\s*$/);
    if (!m) return { ok: false, reason: 'NO_TRAILER' };
    return {
      ok: true,
      status: Number(m[1]),
      final_url: m[2],
      body: out.slice(0, m.index),
    };
  } catch (e) {
    const code = e.status == null ? 'SPAWN' : `CURL_EXIT_${e.status}`;
    return { ok: false, reason: code, detail: String(e.stderr || '').trim().slice(0, 200) };
  }
}

function classify(body, finalUrl) {
  const hay = `${body}\n${finalUrl}`;
  const hits = [];
  for (const [vendor, markers] of FINGERPRINTS) {
    const found = markers.filter((m) => hay.includes(m));
    if (found.length) hits.push({ vendor, markers: found });
  }
  return hits;
}

function probeOne(row) {
  const [utility, states, url, provenance] = row;
  const rec = { utility, states, url, provenance };
  const res = fetchPage(url);

  if (!res.ok) {
    rec.readable = false;
    rec.reason = res.reason;
    if (res.detail) rec.detail = res.detail;
    return rec;
  }
  rec.http_status = res.status;
  rec.final_url = res.final_url;
  rec.bytes = res.body.length;

  if (res.status >= 400 || res.body.length === 0) {
    rec.readable = false;
    rec.reason = res.status >= 400 ? `HTTP_${res.status}` : 'EMPTY_BODY';
    return rec;
  }
  rec.readable = true;
  const hits = classify(res.body, res.final_url);
  rec.vendor_hits = hits;
  rec.vendor = hits.length ? hits[0].vendor : 'UNKNOWN_VENDOR';
  return rec;
}

function summarize(rows) {
  const readable = rows.filter((r) => r.readable);
  const unreadable = rows.filter((r) => !r.readable);
  const byVendor = {};
  for (const r of readable) byVendor[r.vendor] = (byVendor[r.vendor] || 0) + 1;
  const byReason = {};
  for (const r of unreadable) byReason[r.reason] = (byReason[r.reason] || 0) + 1;

  const kubra = readable.filter((r) => r.vendor === 'kubra_stormcenter');
  return {
    candidates: rows.length,
    readable: readable.length,
    unreadable: unreadable.length,
    by_vendor: byVendor,
    unreadable_by_reason: byReason,
    kubra_of_readable: `${kubra.length}/${readable.length}`,
    kubra_utilities: kubra.map((r) => r.utility),
    // The honest denominator caveat, carried in the artifact itself so a
    // reader cannot quote the ratio without it.
    caveat:
      'kubra_of_readable is a share of READABLE PAGES ONLY. Unreadable pages '
      + 'are not evidence of absence. PATTERN-provenance rows that 404 mean '
      + 'our URL guess was wrong, not that the utility has no outage map. '
      + 'This is not a census of US utilities; it is a census of this '
      + 'candidate list.',
  };
}

function selfTest() {
  const checks = [];
  const t = (name, pass, got) => checks.push({ name, pass: !!pass, got });

  // 1. fingerprint ordering: a page with both kubra and mapbox is kubra.
  const h1 = classify('<script src="https://kubra.io/x.js"></script> api.mapbox.com', '');
  t('kubra wins over mapbox', h1[0] && h1[0].vendor === 'kubra_stormcenter', h1[0] && h1[0].vendor);

  // 2. FALSE-ZERO: a 404 must not classify as a vendor-free utility.
  const r404 = { utility: 'x', readable: false, reason: 'HTTP_404' };
  const s = summarize([r404]);
  t('404 not counted as readable', s.readable === 0 && s.unreadable === 1, `${s.readable}/${s.unreadable}`);
  t('404 absent from by_vendor', Object.keys(s.by_vendor).length === 0, JSON.stringify(s.by_vendor));

  // 3. an unknown-vendor readable page is UNKNOWN_VENDOR, never kubra.
  const h3 = classify('<html>plain outage page</html>', 'https://x/');
  t('no false kubra match', h3.length === 0, JSON.stringify(h3));

  // 4. the ratio denominator is readable, not candidates.
  const s2 = summarize([
    { utility: 'a', readable: true, vendor: 'kubra_stormcenter' },
    { utility: 'b', readable: true, vendor: 'esri_arcgis' },
    { utility: 'c', readable: false, reason: 'HTTP_403' },
  ]);
  t('ratio denominator is readable', s2.kubra_of_readable === '1/2', s2.kubra_of_readable);

  // 5. the caveat ships inside the artifact.
  t('caveat present', /not a census/.test(s2.caveat), '');

  // 6. candidate list carries provenance on every row.
  t('every candidate has provenance',
    CANDIDATES.every((c) => c[3] === 'KNOWN' || c[3] === 'PATTERN'),
    CANDIDATES.length);

  // 7. no duplicate candidate URLs (a dup would double-count a vendor).
  const urls = CANDIDATES.map((c) => c[2]);
  t('no duplicate candidate URLs', new Set(urls).size === urls.length, `${new Set(urls).size}/${urls.length}`);

  const failed = checks.filter((c) => !c.pass);
  for (const c of checks) {
    console.log(`${c.pass ? 'PASS' : 'FAIL'}  ${c.name}${c.pass ? '' : `  got=${c.got}`}`);
  }
  console.log(`\n${checks.length - failed.length}/${checks.length} self-tests passed`);
  return failed.length === 0 ? 0 : 1;
}

function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--self-test')) process.exit(selfTest());

  const limit = (() => {
    const i = argv.indexOf('--limit');
    return i >= 0 ? Number(argv[i + 1]) : CANDIDATES.length;
  })();

  const list = CANDIDATES.slice(0, limit);
  const rows = [];
  for (const c of list) {
    const rec = probeOne(c);
    rows.push(rec);
    const tag = rec.readable ? rec.vendor : `UNREADABLE ${rec.reason}`;
    console.log(`${String(rows.length).padStart(2)}  ${rec.utility.padEnd(26)} ${tag}`);
  }

  const summary = summarize(rows);
  const artifact = { generated_utc: new Date().toISOString(), summary, rows };
  fs.mkdirSync(OUT_DIR, { recursive: true });
  fs.writeFileSync(OUT_FILE, `${JSON.stringify(artifact, null, 2)}\n`);

  console.log('\n--- SUMMARY ---');
  console.log(`candidates   ${summary.candidates}`);
  console.log(`readable     ${summary.readable}`);
  console.log(`unreadable   ${summary.unreadable}`);
  console.log(`kubra share  ${summary.kubra_of_readable} of readable`);
  for (const [v, n] of Object.entries(summary.by_vendor).sort((a, b) => b[1] - a[1])) {
    console.log(`  ${v.padEnd(20)} ${n}`);
  }
  console.log(`\nwrote ${OUT_FILE}`);
}

if (require.main === module) main();
module.exports = { classify, summarize, CANDIDATES, FINGERPRINTS };
