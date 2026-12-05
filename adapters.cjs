'use strict';
/**
 * adapters.cjs - one normalizer per outage-map platform.
 *
 * Each adapter returns the SAME shape:
 *
 *   { status: 'OK' | 'NO_INPUT',
 *     detail: string,
 *     granularity: 'AREA' | 'EVENT',
 *     source_generated: ISO string | null,   // the feed's own timestamp
 *     total: { customers_affected, customers_served, outage_count } | null,
 *     areas: [ { area_id, area_name, area_kind, parent, customers_affected,
 *                customers_served, outage_count, etr, cause, lat, lon } ] }
 *
 * TWO RULES THAT ARE NOT NEGOTIABLE HERE, because breaking either turns this
 * from a record into a fabrication:
 *
 *  1. FALSE-ZERO LAW. An unreachable or unparseable feed returns NO_INPUT with
 *     the reason and `total: null`. It NEVER returns an empty area list. "This
 *     utility had no outages" and "we could not read this utility" are
 *     different facts about the world and must never render the same way.
 *
 *  2. GRANULARITY IS DECLARED, NEVER UPGRADED. Kubra's public report is a
 *     COUNTY roll-up: it gives a count of outages per county, not one record
 *     per outage. SRP publishes individual outages with a location. An adapter
 *     states which it got. Presenting county rows as individual outages would
 *     inflate every downstream figure, so `granularity` travels with the data
 *     all the way into the ledger.
 */

const { execFileSync } = require('child_process');

const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';

/** curl, not node fetch. Measured: several utility WAFs (SRP among them) reject
 *  node's TLS fingerprint while clearing curl. This is not a header problem and
 *  cannot be fixed by setting headers. */
function httpGet(url, { timeout = 30, referer = null, accept = 'application/json, text/plain, */*' } = {}) {
  const args = ['-sS', '-L', '--max-redirs', '5', '--max-time', String(timeout), '-A', UA, '-H', `Accept: ${accept}`];
  if (referer) args.push('-H', `Referer: ${referer}`);
  args.push('-w', '\n@@HTTP@@%{http_code}@@', url);
  try {
    const out = execFileSync('curl', args, {
      encoding: 'utf8', maxBuffer: 24 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'], timeout: (timeout + 10) * 1000,
    });
    const m = out.match(/\n@@HTTP@@(\d+)@@\s*$/);
    if (!m) throw new Error('curl wrote no status trailer');
    const status = Number(m[1]);
    const body = out.slice(0, m.index);
    if (status !== 200) throw new Error(`HTTP ${status} from ${url}`);
    if (!body.trim()) throw new Error(`empty body from ${url}`);
    return body;
  } catch (e) {
    if (e.message && /^HTTP |^empty body|^curl wrote/.test(e.message)) throw e;
    throw new Error(`curl failed on ${url}: ${String(e.stderr || e.message).trim().slice(0, 160)}`);
  }
}

function getJSON(url, opts) {
  const body = httpGet(url, opts);
  try {
    return JSON.parse(body);
  } catch (e) {
    throw new Error(`${url} did not return JSON: ${e.message}`);
  }
}

const noInput = (detail) => ({
  status: 'NO_INPUT', detail, granularity: null, source_generated: null, total: null, areas: null,
});

/* ───────────────────────────────────────────────────────────────────────────
 * KUBRA StormCenter
 *
 * One adapter, many utilities. Every StormCenter deployment answers the same
 * four hops, so a new utility costs a config entry and no code:
 *
 *   1. GET <map page>                     -> BOOTSTRAP_CONFIG: instanceId, viewId
 *   2. GET /stormcenter/api/v1/stormcenters/<i>/views/<v>/currentState
 *                                         -> data.interval_generation_data,
 *                                            stormcenterDeploymentId
 *   3. GET .../views/<v>/configuration/<deploymentId>
 *                                         -> config.reports.data
 *                                              .interval_generation_data[].source
 *   4. GET <dataBucket>/<interval>/<source>
 *                                         -> the area report
 *
 * Hop 3 is the one that matters and the one a guesser misses. The report
 * filename is a per-deployment UUID; it cannot be derived, only read out of
 * the configuration the vendor serves. Hard-coding a path observed on one
 * utility would silently 404 on every other one.
 * ───────────────────────────────────────────────────────────────────────── */

function parseBootstrap(html) {
  const pick = (k) => {
    const m = html.match(new RegExp(`${k}\\s*:\\s*['"]([0-9a-fA-F-]{36})['"]`));
    return m ? m[1] : null;
  };
  const instanceId = pick('instanceId');
  const viewId = pick('viewId');
  const host = (html.match(/host\s*:\s*['"](https?:\/\/[^'"]+)['"]/) || [])[1] || 'https://kubra.io';
  const bucket = (html.match(/dataBucket\s*:\s*['"](https?:\/\/[^'"]+)['"]/) || [])[1] || host;
  if (!instanceId || !viewId) return null;
  return { instanceId, viewId, host: host.replace(/\/+$/, ''), bucket: bucket.replace(/\/+$/, '') };
}

/** Classify the ETR field into an explicit state. An unrecognised 'ETR-*'
 *  literal becomes UNKNOWN_<literal> rather than being silently folded into
 *  NONE - a vendor adding a fourth state must surface, not disappear. */
function etrState(raw) {
  if (raw === undefined || raw === null || raw === '') return 'NONE';
  if (raw === 'ETR-NULL') return 'NONE';
  if (raw === 'ETR-EXP') return 'EXPIRED';
  if (/^ETR-/.test(raw)) return `UNKNOWN_${raw}`;
  return Number.isNaN(Date.parse(raw)) ? `UNPARSEABLE_${String(raw).slice(0, 20)}` : 'PUBLISHED';
}

/** Flatten Kubra's nested state -> county tree into one row per area.
 *  Only areas with a live outage are kept; the utility-wide zero is carried by
 *  the TOTAL row, so a quiet county does not cost a ledger row every tick. */
function flattenKubraAreas(node, parent, out) {
  for (const a of node || []) {
    const custA = a.cust_a && typeof a.cust_a.val === 'number' ? a.cust_a.val : 0;
    const nOut = typeof a.n_out === 'number' ? a.n_out : 0;
    if (custA > 0 || nOut > 0) {
      const bbox = a.gotoMap && Array.isArray(a.gotoMap.bbox) ? a.gotoMap.bbox : null;
      out.push({
        area_id: a.areaId || `${a.key}|${parent || ''}|${a.name}`,
        area_name: a.name,
        area_kind: a.key || null,
        parent: parent || null,
        customers_affected: custA,
        customers_served: typeof a.cust_s === 'number' ? a.cust_s : null,
        outage_count: nOut,
        // Kubra publishes THREE distinct ETR states in one string field, and
        // conflating them destroys the most valuable thing in this feed:
        //
        //   a timestamp  an estimate is published            -> PUBLISHED
        //   'ETR-NULL'   no estimate published                -> NONE
        //   'ETR-EXP'    the published estimate has EXPIRED   -> EXPIRED
        //                and the power is still out
        //
        // ETR-EXP is the utility's own feed stating it blew its own estimate.
        // It is overwritten within minutes and nobody keeps the series. Storing
        // it in the timestamp field would have thrown it away as unparseable.
        etr: a.etr && !/^ETR-/.test(a.etr) ? a.etr : null,
        etr_state: etrState(a.etr),
        cause: null, // the public county report carries no cause field.
        lat: bbox ? (bbox[1] + bbox[3]) / 2 : null,
        lon: bbox ? (bbox[0] + bbox[2]) / 2 : null,
        // Kept verbatim, not just as a centre point: the cluster-tile layer
        // below enumerates tiles over this box, and a centre cannot do that.
        bbox: bbox ? bbox.slice(0, 4) : null,
      });
    }
    if (Array.isArray(a.areas) && a.areas.length) {
      flattenKubraAreas(a.areas, a.name, out);
    }
  }
}

/* ───────────────────────────────────────────────────────────────────────────
 * KUBRA CLUSTER TILES - the EVENT layer under the county roll-up.
 *
 * The public county report is a roll-up: n_out per county, no incident
 * identity. The map itself is not drawn from that report. It is drawn from
 * quadkey tiles, and those tiles carry fields the report does not have at all:
 *
 *   inc_id          the utility's own incident number - a STABLE key, which is
 *                   what makes a real per-incident duration series possible.
 *                   The county report can only ever say "3 outages here".
 *   crew_status     Awaiting Assignment / Dispatched / Working / Reassigning.
 *                   A crew-dispatch series. No public archive keeps it.
 *   cause           'Power Line Damaged', 'Pending Investigation', verbatim.
 *   etrRange        the customer-facing restoration WINDOW string.
 *   geom.p          the incident location, as an encoded polyline point.
 *
 * ⚠️ etrRange IS THE SHARP EDGE OF THE DISCLOSURE-PARITY FINDING, not a
 * duplicate of etr. Observed live on Dominion: a tile carried
 * `etr: 'ETR-NULL'` - the machine field saying NO ESTIMATE EXISTS - while
 * `etrRange` on the same incident read 'Today at 7:00 PM - 10:00 PM'. The
 * structured field and the string shown to the customer disagree. Both are
 * stored, separately, and neither is derived from the other.
 *
 * THE PATH, derived and then confirmed against a browser net-log, because it
 * cannot be guessed:
 *
 *   <bucket>/cluster-data/<qkh>/<layerId>/<intervalId>/public/cluster-1/<quadkey>.json
 *
 * where `cluster_interval_generation_data` in currentState supplies
 * `cluster-data/{qkh}/<layerId>/<intervalId>` and **qkh is the last three
 * characters of the quadkey, REVERSED**.
 *
 * ⚠️ THE CLUSTER LEVEL IS PER-DEPLOYMENT AND MUST BE READ, NEVER ASSUMED.
 * Measured across five deployments in one run: Dominion and Alabama Power are
 * `cluster-1`, Georgia Power and Appalachian Power are `cluster-2`, Oncor is
 * `cluster-3`. Hard-coding either value 404s on most of the fleet - a first
 * pass assuming `cluster-3` read nothing anywhere, and a second assuming
 * `cluster-1` read 12 of 15 utilities and declared the other three
 * UNVERIFIED_PATH. The level is published in the deployment configuration as
 * `info-box-title-cluster-<N>-cluster`, so it is read out of hop 3 like the
 * report filename, and a deployment that does not publish it is PROBED
 * against a real 200 rather than guessed at.
 *
 * DEPTH IS CARRIED BY THE QUADKEY LENGTH, not by the level number.
 *
 * De-clustering is a function of quadkey length. Measured on one Dominion
 * area in one generation: z7 -> 5 items, all `cluster: true`, zero inc_id;
 * z9 -> 9 items, 7 of them `cluster: false` WITH an inc_id. So the zoom is
 * not cosmetic - it is the difference between a count and an incident.
 * ───────────────────────────────────────────────────────────────────────── */

const CLUSTER_LEVELS_PROBED = ['cluster-1', 'cluster-2', 'cluster-3', 'cluster-4', 'cluster-5'];
const EVENT_ZOOM_DEFAULT = 9;
const EVENT_TILE_CAP_DEFAULT = 60;

/** The cluster level this deployment publishes, read out of its configuration.
 *  Returns null rather than a default - an unreadable level is probed against a
 *  real 200, never assumed. */
function clusterLevelFromConfig(cfg) {
  const text = typeof cfg === 'string' ? cfg : JSON.stringify(cfg || {});
  const m = text.match(/info-box-title-(cluster-\d+)-cluster/);
  return m ? m[1] : null;
}

/** Bing/Kubra quadkey for a point at zoom z. */
function quadkeyFor(lat, lon, z) {
  const clamped = Math.max(-85.05112878, Math.min(85.05112878, lat));
  const sin = Math.sin((clamped * Math.PI) / 180);
  const n = 2 ** z;
  const x = Math.min(n - 1, Math.max(0, Math.floor(((lon + 180) / 360) * n)));
  const y = Math.min(n - 1, Math.max(0, Math.floor((0.5 - Math.log((1 + sin) / (1 - sin)) / (4 * Math.PI)) * n)));
  let q = '';
  for (let i = z; i > 0; i--) {
    let d = 0;
    const m = 1 << (i - 1);
    if ((x & m) !== 0) d += 1;
    if ((y & m) !== 0) d += 2;
    q += String(d);
  }
  return q;
}

/** The tile directory shard: last three characters of the quadkey, reversed. */
function quadkeyShard(q) {
  return q.slice(-3).split('').reverse().join('');
}

/** Every quadkey at zoom z covering a [west, south, east, north] box.
 *  Returns { keys, capped } - a truncated enumeration says so out loud rather
 *  than quietly covering part of the box. */
function quadkeysForBbox(bbox, z, cap) {
  if (!Array.isArray(bbox) || bbox.length < 4) return { keys: [], capped: 0 };
  const [w, s, e, n] = bbox.map(Number);
  if ([w, s, e, n].some((v) => !Number.isFinite(v))) return { keys: [], capped: 0 };
  const stepLat = 180 / 2 ** z;
  const stepLon = 360 / 2 ** z;
  const keys = [];
  let capped = 0;
  for (let lat = Math.min(s, n); lat <= Math.max(s, n) + stepLat; lat += stepLat / 2) {
    for (let lon = Math.min(w, e); lon <= Math.max(w, e) + stepLon; lon += stepLon / 2) {
      const q = quadkeyFor(lat, lon, z);
      if (keys.includes(q)) continue;
      if (keys.length >= cap) { capped += 1; continue; }
      keys.push(q);
    }
  }
  return { keys, capped };
}

/** Google encoded-polyline decode, precision 5. Kubra stores each incident
 *  location as a one-point polyline in `geom.p[0]`. */
function decodePolyline(str) {
  const out = [];
  let i = 0; let lat = 0; let lon = 0;
  while (i < str.length) {
    let shift = 0; let result = 0; let b;
    do { b = str.charCodeAt(i++) - 63; result |= (b & 0x1f) << shift; shift += 5; } while (b >= 0x20 && i < str.length);
    lat += (result & 1) ? ~(result >> 1) : (result >> 1);
    shift = 0; result = 0;
    do { b = str.charCodeAt(i++) - 63; result |= (b & 0x1f) << shift; shift += 5; } while (b >= 0x20 && i < str.length);
    lon += (result & 1) ? ~(result >> 1) : (result >> 1);
    out.push([lat / 1e5, lon / 1e5]);
  }
  return out;
}

/** Tile fetch that reports its own HTTP status instead of throwing, because a
 *  404 here is a MEANINGFUL observation and an exception is not.
 *
 *  ONE curl process for the whole batch, `--parallel`. Sequentially this cost
 *  more wall-clock than the 5-minute collection period it has to fit inside -
 *  and a collector slower than the feed's own ~7-10 minute generation period
 *  does not record a series, it records a sample of one.
 *
 *  `--compressed` is not optional: the tiles are stored gzip-encoded on S3 and
 *  arrive as binary without it. */
function fetchTiles(urls, referer, maxParallel = 8) {
  const os = require('os');
  const fs = require('fs');
  const path = require('path');
  const out = new Map();
  if (!urls.length) return out;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'outrec-tiles-'));
  try {
    const args = ['-sS', '-L', '--compressed', '--max-redirs', '3', '--max-time', '20',
      '--parallel', '--parallel-max', String(maxParallel), '-A', UA,
      '-H', 'Accept: application/json, */*'];
    if (referer) args.push('-H', `Referer: ${referer}`);
    // NOT a leading '@': curl reads the write-out format FROM A FILE when the
    // argument starts with one, and the whole batch fails with
    // "option -w: error encountered when reading a file".
    args.push('-w', 'TILE %{http_code} %{filename_effective}\\n');
    urls.forEach((u, i) => { args.push('-o', path.join(dir, `t${i}`), u); });
    let stdout = '';
    try {
      stdout = execFileSync('curl', args, {
        encoding: 'utf8', maxBuffer: 8 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'], timeout: 120000,
      });
    } catch (e) {
      // A partial batch is still real: curl exits nonzero if ANY transfer
      // failed, and the trailers for the ones that succeeded are on stdout.
      stdout = String(e.stdout || '');
    }
    const byFile = new Map();
    for (const line of stdout.split('\n')) {
      const m = line.match(/^TILE (\d+) (\S+)\s*$/);
      if (m) byFile.set(m[2], Number(m[1]));
    }
    urls.forEach((u, i) => {
      const f = path.join(dir, `t${i}`);
      const status = byFile.has(f) ? byFile.get(f) : 0;
      let body = null;
      if (status === 200) {
        try { body = fs.readFileSync(f, 'utf8'); } catch (e) { body = null; }
      }
      out.set(u, { status, body, error: status === 0 ? 'no curl trailer for this transfer' : null });
    });
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* nothing to clean */ }
  }
  return out;
}

/** One tile -> incident rows. A clustered item carries no inc_id and is NOT an
 *  incident; it is kept, flagged `clustered: true`, so a tile is never silently
 *  half-read, but it must not be counted as an event. */
function tileToEvents(json, quadkeyStr) {
  const rows = [];
  for (const item of (json && Array.isArray(json.file_data) ? json.file_data : [])) {
    const d = item.desc || {};
    const pt = d && item.geom && Array.isArray(item.geom.p) && item.geom.p.length
      ? (decodePolyline(item.geom.p[0])[0] || null) : null;
    const lang = (v) => (v && typeof v === 'object' ? (v.orig || v['EN-US'] || null) : (v == null ? null : String(v)));
    rows.push({
      incident_id: d.inc_id || null,
      clustered: d.cluster === true,
      tile_item_id: item.id || null,
      quadkey: quadkeyStr,
      customers_affected: d.cust_a && typeof d.cust_a.val === 'number' ? d.cust_a.val : null,
      outage_count: typeof d.n_out === 'number' ? d.n_out : null,
      crew_status: lang(d.crew_status),
      cause: lang(d.cause),
      // etr and etr_range are stored SEPARATELY and on purpose - see the
      // block comment above. They have been observed disagreeing.
      etr: d.etr && !/^ETR-/.test(d.etr) ? d.etr : null,
      etr_state: etrState(d.etr),
      etr_range: typeof d.etrRange === 'string' ? d.etrRange : null,
      etr_confidence: d.etr_confidence == null ? null : d.etr_confidence,
      comments: d.comments == null ? null : String(d.comments).slice(0, 400),
      start_time: d.start_time || null,
      lat: pt ? pt[0] : null,
      lon: pt ? pt[1] : null,
    });
  }
  return rows;
}

/** Pull the EVENT layer for the areas that already report an outage.
 *
 * ⚠️ FALSE-ZERO LAW, APPLIED TO A 404. An absent tile and a WRONG PATH return
 * the identical 404 (S3 NoSuchKey). So "no tile means no outages" is only
 * readable once this run has seen at least one 200 on the same template. Until
 * then the whole pull is UNVERIFIED_PATH and the event list is null, never
 * empty - exactly as an unreachable feed is NO_INPUT rather than zero.
 *
 * Tiles are enumerated only over areas the county report ALREADY says have an
 * outage. That is not an optimisation: a blind grid crawl of a service
 * territory would be thousands of requests per tick against a utility's CDN.
 */
function kubraEvents({ bucket, clusterTmpl, areas, mapUrl, zoom, tileCap, level }) {
  const z = Number(zoom) || EVENT_ZOOM_DEFAULT;
  const cap = Number(tileCap) || EVENT_TILE_CAP_DEFAULT;
  const coverage = {
    level: level || null,
    level_source: level ? 'configuration' : null,
    zoom: z,
    tile_cap: cap,
    areas_with_bbox: 0,
    areas_without_bbox: 0,
    tiles_requested: 0,
    tiles_200: 0,
    tiles_404: 0,
    tiles_error: 0,
    tiles_unenumerated: 0,
    path_verified: false,
    status: 'UNVERIFIED_PATH',
    detail: null,
  };
  if (!clusterTmpl || !/\{qkh\}/.test(clusterTmpl)) {
    coverage.status = 'NO_CLUSTER_TEMPLATE';
    coverage.detail = 'currentState carried no cluster_interval_generation_data with a {qkh} placeholder';
    return { events: null, coverage };
  }

  /* LEAVES ONLY. Kubra's area tree carries the state AND its counties, and a
   * state bbox at zoom 9 is hundreds of tiles that the county bboxes already
   * cover. Enumerating a parent is pure duplicate load on a utility's CDN, so
   * any area that is some other area's `parent` is skipped for tiling. It is
   * still a full AREA row; this only decides what gets tiled. */
  const parents = new Set((areas || []).map((a) => a.parent).filter(Boolean));
  const leaves = (areas || []).filter((a) => !parents.has(a.area_name));
  coverage.areas_total = (areas || []).length;
  coverage.areas_tiled_as_leaf = leaves.length;

  const wanted = [];
  for (const a of leaves) {
    if (!a.bbox) { coverage.areas_without_bbox += 1; continue; }
    coverage.areas_with_bbox += 1;
    const { keys, capped } = quadkeysForBbox(a.bbox, z, cap);
    coverage.tiles_unenumerated += capped;
    for (const k of keys) if (!wanted.includes(k)) wanted.push(k);
  }
  if (!wanted.length) {
    coverage.detail = 'no area carried a bbox, so no tile could be enumerated';
    return { events: null, coverage };
  }

  const tileUrl = (lv, q) => `${bucket}/${clusterTmpl.replace('{qkh}', quadkeyShard(q))}/public/${lv}/${q}.json`;

  /* THE LEVEL, IF THE CONFIGURATION DID NOT NAME IT. One tile, every candidate
   * level, and the level that returns 200 is the level. This is a measurement,
   * not a default: if none answers, the pull stays UNVERIFIED_PATH below and
   * reports nothing rather than reporting zero. */
  let lvl = level;
  if (!lvl) {
    const probe = wanted[0];
    const probes = CLUSTER_LEVELS_PROBED.map((lv) => tileUrl(lv, probe));
    const got = fetchTiles(probes, mapUrl, 5);
    coverage.tiles_requested += probes.length;
    for (let i = 0; i < probes.length; i++) {
      const r = got.get(probes[i]);
      if (r && r.status === 200) { lvl = CLUSTER_LEVELS_PROBED[i]; coverage.level_source = 'probe'; break; }
      if (r && r.status === 404) coverage.tiles_404 += 1; else coverage.tiles_error += 1;
    }
    coverage.level = lvl || null;
    if (!lvl) {
      coverage.status = 'UNVERIFIED_PATH';
      coverage.detail = `no cluster level answered 200 on probe tile ${probe}`
        + ` (tried ${CLUSTER_LEVELS_PROBED.join(', ')}) - a 404 is indistinguishable from a wrong`
        + ' path, so this is NOT a claim that there were no incidents';
      return { events: null, coverage };
    }
  }

  const byId = new Map();
  const clustersOnly = [];
  const take = wanted.slice(0, cap);
  const urlToKey = new Map();
  for (const q of take) urlToKey.set(tileUrl(lvl, q), q);
  const fetched = fetchTiles([...urlToKey.keys()], mapUrl);
  for (const [url, q] of urlToKey) {
    coverage.tiles_requested += 1;
    const r = fetched.get(url) || { status: 0, body: null };
    if (r.status === 404) { coverage.tiles_404 += 1; continue; }
    if (r.status !== 200 || !r.body) { coverage.tiles_error += 1; continue; }
    let json;
    try { json = JSON.parse(r.body); } catch (e) { coverage.tiles_error += 1; continue; }
    coverage.tiles_200 += 1;
    coverage.path_verified = true;
    for (const row of tileToEvents(json, q)) {
      if (row.incident_id) {
        // The same incident appears in overlapping tiles. Last write wins and
        // the key is the utility's own id, so the count cannot inflate.
        byId.set(row.incident_id, row);
      } else {
        clustersOnly.push(row);
      }
    }
  }
  coverage.tiles_unenumerated += Math.max(0, wanted.length - cap);

  if (!coverage.path_verified) {
    coverage.status = 'UNVERIFIED_PATH';
    coverage.detail = `${coverage.tiles_requested} tile(s) requested, not one returned 200`
      + ` (${coverage.tiles_404} x 404, ${coverage.tiles_error} error) - a 404 is indistinguishable`
      + ' from a wrong path, so this is NOT a claim that there were no incidents';
    return { events: null, coverage };
  }

  coverage.incidents = byId.size;
  coverage.clustered_items_not_counted = clustersOnly.length;
  /* ⚠️ CLUSTERED_ONLY IS THE FALSE-ZERO LAW ONE LEVEL DEEPER. A deployment can
   * serve a verified 200 tile that carries outage items and still never expose
   * an incident id - measured on Oncor and Georgia Power at every zoom from 9
   * to 13: items present, inc_id null on every one of them. Reporting that as
   * `0 incidents, OK` would read as "this utility had no incidents" when what
   * happened is that this utility does not publish incident identity. */
  if (byId.size === 0 && clustersOnly.length > 0) coverage.status = 'CLUSTERED_ONLY';
  else coverage.status = coverage.tiles_unenumerated > 0 ? 'PARTIAL' : 'OK';
  coverage.detail = (coverage.status === 'CLUSTERED_ONLY'
    ? `this deployment published ${clustersOnly.length} clustered item(s) and NO incident id at zoom ${z}`
      + ' - that is an absence of incident IDENTITY, not an absence of incidents'
    : `${byId.size} incident(s) with an id from ${coverage.tiles_200} ${lvl} tile(s)`)
    + (clustersOnly.length && coverage.status !== 'CLUSTERED_ONLY'
      ? `, ${clustersOnly.length} still-clustered item(s) NOT counted as incidents` : '')
    + (coverage.tiles_unenumerated ? `, ${coverage.tiles_unenumerated} tile(s) left unenumerated at cap ${cap}` : '');
  return { events: [...byId.values()], coverage };
}

async function kubra(target) {
  const mapUrl = target.map_url;
  if (!mapUrl) return noInput('config entry has no map_url');

  let boot = null;
  /* HOP 1 IS SKIPPABLE, AND ONLY HOP 1.
   *
   * Some StormCenter deployments do not put BOOTSTRAP_CONFIG in the map page's
   * HTML at all - the ids are assembled by script at runtime. ComEd is one:
   * the page carries no instanceId, and the deployment is nonetheless a real
   * StormCenter, which is why the census first recorded it as an unidentified
   * vendor. Pinning observed ids in the config entry recovers those utilities.
   *
   * These are IDS, not a data path. Hops 2, 3 and 4 still run in full against
   * the vendor's own responses, so nothing downstream is hard-coded and a
   * stale id fails loudly at hop 2 rather than serving a wrong number. */
  if (target.instance_id && target.view_id) {
    boot = {
      instanceId: target.instance_id,
      viewId: target.view_id,
      host: (target.host || 'https://kubra.io').replace(/\/+$/, ''),
      bucket: (target.data_bucket || target.host || 'https://kubra.io').replace(/\/+$/, ''),
    };
  } else {
    try {
      boot = parseBootstrap(httpGet(mapUrl, { accept: 'text/html,application/xhtml+xml', timeout: 25 }));
    } catch (e) {
      return noInput(`hop1 map page: ${e.message}`);
    }
  }
  if (!boot) return noInput('hop1 map page had no BOOTSTRAP_CONFIG instanceId/viewId - not a StormCenter deployment');

  const api = `${boot.host}/stormcenter/api/v1/stormcenters/${boot.instanceId}/views/${boot.viewId}`;

  let state;
  try {
    state = getJSON(`${api}/currentState?preview=false`, { referer: mapUrl });
  } catch (e) {
    return noInput(`hop2 currentState: ${e.message}`);
  }
  /* THE FIELDS NOBODY KEEPS.
   *
   * A StormCenter deployment publishes, in the clear, whether the operator is
   * permitted to overwrite the customers-affected figure and the restoration
   * estimate SHOWN TO THE PUBLIC, and whether a given generation of the feed
   * actually was overwritten. It also publishes the page mode, and a flag that
   * pauses publication of the map entirely.
   *
   * Every one of these is overwritten on the next generation, roughly every
   * seven to ten minutes, and no public archive keeps them. During a major
   * event - precisely when they would matter - today's value is gone within
   * the hour.
   *
   * THE DISTINCTION THAT MUST NOT BE BLURRED, and the reason these are stored
   * in two separate blocks with different names:
   *
   *   override_permissions   a CAPABILITY is enabled on the deployment. It
   *                          says an operator MAY overwrite a figure. It is
   *                          NOT evidence that any figure was overwritten.
   *   overwritten_this_generation
   *                          the feed's own per-generation flag that a figure
   *                          IN THIS PAYLOAD was overwritten.
   *
   * Reading the first as the second would be an accusation built on a
   * configuration setting. The record keeps both and conflates neither. */
  const am = ((state.controlCenter || {}).areaManager) || {};
  const overridePermissions = {
    customers_affected_override_enabled: am.customersAffectedOverride === true,
    etr_override_enabled: am.etrOverride === true,
    customers_affected_override_disabled: am.disableOutagesCustomersAffectedOverride === true,
    etr_override_disabled: am.disableOutagesEtrOverride === true,
  };
  const interval = state && state.data && state.data.interval_generation_data;
  const clusterTmpl = state && state.data && state.data.cluster_interval_generation_data;
  const deploymentId = state && state.stormcenterDeploymentId;
  if (!interval) return noInput('hop2 currentState carried no data.interval_generation_data');
  if (!deploymentId) return noInput('hop2 currentState carried no stormcenterDeploymentId');

  let cfg;
  try {
    cfg = getJSON(`${api}/configuration/${deploymentId}?preview=false`, { referer: mapUrl });
  } catch (e) {
    return noInput(`hop3 configuration: ${e.message}`);
  }
  const reports = (((cfg.config || {}).reports || {}).data || {}).interval_generation_data || [];
  // Prefer an anonymously-readable report; a login-gated one is not ours to take.
  const pub = reports.filter((r) => r && r.source
    && (!r.accessPolicy || r.accessPolicy.anonymous === true));
  if (!pub.length) {
    return noInput(`hop3 configuration listed ${reports.length} report(s), none anonymously readable`);
  }

  // Walk every public report and keep the first that yields area rows. Some
  // deployments publish a county report and a service-area report; which one
  // carries the hierarchy differs per utility, so we read rather than assume.
  const tried = [];
  for (const r of pub) {
    const url = `${boot.bucket}/${interval}/${r.source}`;
    let rep;
    try {
      rep = getJSON(url, { referer: mapUrl });
    } catch (e) {
      tried.push(`${r.source}: ${e.message}`);
      continue;
    }
    const areasRoot = rep && rep.file_data && rep.file_data.areas;
    if (!Array.isArray(areasRoot)) {
      tried.push(`${r.source}: no file_data.areas array`);
      continue;
    }
    const areas = [];
    flattenKubraAreas(areasRoot, null, areas);

    // Totals come from the summary file, which is a separate source and is the
    // utility's own published figure. Deriving a total by summing county rows
    // would double-count the state->county hierarchy.
    let total = null;
    let generated = null;
    let publish = null;
    let overwritten = null;
    const summarySource = ((((cfg.config || {}).summary || {}).data || {}).interval_generation_data || {}).source;
    if (summarySource) {
      try {
        const s = getJSON(`${boot.bucket}/${interval}/${summarySource}`, { referer: mapUrl });
        const sd = (s || {}).summaryFileData || {};
        const t = (sd.totals || [])[0];
        generated = sd.date_generated || null;
        publish = {
          // 'BLUESKY' is normal operations. A deployment switches mode during
          // an event, so the TIMESTAMP OF THE TRANSITION is the un-backfillable
          // fact here, not the steady-state value.
          page_mode: (sd.page_mode || {}).mode || null,
          // A utility can stop publishing its outage map. If that is ever true
          // during an event it is the most consequential row in this record.
          pause_publish: (sd.page_mode || {}).pausePublish === true,
        };
        overwritten = {
          customers_affected_overwritten: sd.overwritten_ca === true,
          etr_overwritten: sd.overwritten_etr === true,
        };
        if (t) {
          total = {
            customers_affected: t.total_cust_a && typeof t.total_cust_a.val === 'number' ? t.total_cust_a.val : null,
            customers_served: typeof t.total_cust_s === 'number' ? t.total_cust_s : null,
            outage_count: typeof t.total_outages === 'number' ? t.total_outages : null,
          };
        }
      } catch (e) {
        // A readable area report with an unreadable summary is still a real
        // observation. Record the areas and say the total is unknown - do not
        // substitute a sum that means something different.
        tried.push(`summary ${summarySource}: ${e.message}`);
      }
    }

    /* The EVENT layer. Opt-out, not opt-in: a Kubra deployment that publishes a
     * cluster template gets its incidents read. `events: false` in the config
     * entry turns it off for one utility. The county report stands on its own
     * either way - an unverified or empty event pull never changes an area row. */
    let events = null;
    let eventCoverage = null;
    if (target.events !== false) {
      const ev = kubraEvents({
        bucket: boot.bucket,
        clusterTmpl,
        areas,
        mapUrl,
        zoom: target.event_zoom,
        tileCap: target.event_tile_cap,
        level: target.event_cluster_level || clusterLevelFromConfig(cfg),
      });
      events = ev.events;
      eventCoverage = ev.coverage;
    }

    return {
      status: 'OK',
      detail: `${areas.length} area(s) with an active outage`
        + (total ? `, ${total.customers_affected} customers affected, ${total.outage_count} outage(s)` : ', utility total UNKNOWN')
        + (eventCoverage ? ` | events ${eventCoverage.status}: ${eventCoverage.detail}` : '')
        + (tried.length ? ` [notes: ${tried.join('; ')}]` : ''),
      granularity: 'AREA',
      // Declared, never upgraded. The areas are still a county roll-up; the
      // events are a SEPARATE observation with its own granularity and its own
      // coverage block, so a reader can never mistake one for the other.
      event_granularity: events ? 'EVENT' : null,
      events,
      event_coverage: eventCoverage,
      source_generated: generated,
      total,
      areas,
      publish,
      overwritten_this_generation: overwritten,
      override_permissions: overridePermissions,
      provenance: {
        platform: 'kubra_stormcenter',
        instance_id: boot.instanceId,
        view_id: boot.viewId,
        interval_path: interval,
        cluster_path: clusterTmpl || null,
        report_source: r.source,
      },
    };
  }
  return noInput(`hop4 no public report yielded areas: ${tried.join('; ')}`);
}

/* ───────────────────────────────────────────────────────────────────────────
 * SRP - Salt River Project (Phoenix). Its own platform, not Kubra.
 *
 * This is the one feed that publishes INDIVIDUAL outages with a location and a
 * verbatim cause, so it is the only EVENT-granularity source here. The same
 * endpoint already backs core/outage_clock.cjs on this box.
 * ───────────────────────────────────────────────────────────────────────── */

async function srp(target) {
  const url = target.feed_url || 'https://myaccount.srpnet.com/myaccountapi/api/outages/getall';
  let rows;
  try {
    rows = getJSON(url, { referer: 'https://myaccount.srpnet.com/power/outages/map', timeout: 45 });
  } catch (e) {
    return noInput(`srp feed: ${e.message}`);
  }
  const list = Array.isArray(rows) ? rows : (rows && Array.isArray(rows.outages) ? rows.outages : null);
  if (!list) return noInput('srp feed did not return an outage array');

  const areas = list.map((o) => ({
    area_id: `SRP|outage|${o.outageId}`,
    area_name: o.crossRoadText || `outage ${o.outageId}`,
    area_kind: 'outage',
    parent: null,
    customers_affected: typeof o.numberCustomersAffected === 'number' ? o.numberCustomersAffected : null,
    customers_served: null,
    outage_count: 1,
    etr: o.estimatedRestorationTime || null,
    etr_state: etrState(o.estimatedRestorationTime),
    cause: o.outageProblem || null,
    lat: typeof o.latitude === 'number' ? o.latitude : null,
    lon: typeof o.longitude === 'number' ? o.longitude : null,
    began: o.outageBegan || null,
    planned: !!o.isMaintenanceOutage,
  }));

  return {
    status: 'OK',
    detail: `${areas.length} individual outage(s)`,
    granularity: 'EVENT',
    source_generated: null, // the SRP feed publishes no generation timestamp.
    total: {
      customers_affected: areas.reduce((s, a) => s + (a.customers_affected || 0), 0),
      customers_served: null,
      outage_count: areas.length,
    },
    areas,
    provenance: { platform: 'srp_own', feed_url: url },
  };
}

const ADAPTERS = { kubra, srp };

module.exports = {
  ADAPTERS, parseBootstrap, flattenKubraAreas, etrState, noInput, httpGet, getJSON,
  quadkeyFor, quadkeyShard, quadkeysForBbox, decodePolyline, tileToEvents, kubraEvents,
  CLUSTER_LEVELS_PROBED, EVENT_ZOOM_DEFAULT, clusterLevelFromConfig,
};
