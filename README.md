[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/StillOSdev/outage-record/badge)](https://securityscorecards.dev/viewer/?uri=github.com/StillOSdev/outage-record)

# outage-record

**A signed, anchored record of what utility outage maps published — including
the fields they overwrite and nobody keeps.**

Zero dependencies. Node 18+.

```
node index.cjs init                      generate the signing key
node index.cjs collect                   poll every configured feed, append rows
node index.cjs verify                    recompute chain + signatures from genesis
node index.cjs episodes                  reconstruct bounded outage episodes
node index.cjs incidents                 per-incident duration, crew status, cause
node index.cjs etr                       published estimate vs observed restoration
node index.cjs coverage                  per-utility observation gaps
node index.cjs findings                  what is publishable, and what is withheld
node index.cjs export                    publishable dataset + report
node index.cjs anchor                    print the head digest to publish
node index.cjs --self-test               94 self-tests, 27 negative controls
```

## What this is not

**It is not the biggest outage dataset, and it is not first.**
[PowerOutage.us](https://poweroutage.us) has been collecting this since 2017,
covers 900+ utilities, and sells county- and city-level history at ten-minute
resolution. This project tracks 20 configured utilities, 19 of which read. On
coverage and on history depth it loses, and it will keep losing.

An earlier draft of this README argued that the series did not exist. That was
wrong, and the claim is retracted rather than quietly deleted. It also claimed a
resolution advantage. Measured: 4 of 15 utilities regenerated inside a 113-second
window, median feed age 315 seconds, and 20 consecutive Dominion samples over 6.7
minutes showed no change. The generation period is roughly 7–10 minutes — the
same as the incumbent's. **There is no resolution moat.**

What is left after taking both of those away is narrower and actually defensible.

## What is actually here

### 1. The record cannot be rewritten, and that is checkable by a stranger

Every observation is appended to a hash-chained, Ed25519-signed log. `verify`
walks from the genesis row forward, recomputes each digest over the row content
*and its predecessor's digest*, and checks every signature. Five negative
controls in the self-test must each FAIL to verify:

| negative control | what it proves |
|---|---|
| one customer count edited | content tampering is caught |
| a row deleted from the middle | removal breaks the chain |
| two rows swapped | order is part of what is signed |
| a row re-signed with another key | foreign signatures are rejected |
| an empty ledger | emptiness is `NO_INPUT`, never a clean pass |

CI tampers with a real collected log on every push and fails the build if
`verify` accepts it.

`anchor` publishes the head digest. **An anchor refuses to anchor a ledger with
fewer rows than a prior anchor**, so a shortened history cannot be laundered
through a fresh anchor. A dataset you have to trust the publisher about is a
different product from one a court can check. Nobody else in this lane publishes
a chain.

### 2. The operator-override and publication-pause flags

A StormCenter deployment publishes, in the clear, whether an operator is
permitted to overwrite the customers-affected figure and the restoration
estimate **shown to the public**, whether a given generation *was* overwritten,
the page mode, and a flag that pauses publication of the map entirely.

Every one of those is overwritten on the next generation and no public archive
keeps them. During a major event — precisely when they matter — today's value is
gone within the hour.

Two things are stored separately and must never be blurred:

```
override_permissions          a CAPABILITY is enabled. An operator MAY
                              overwrite a figure. NOT evidence that any
                              figure was overwritten.
overwritten_this_generation   the feed's own per-generation flag that a
                              figure IN THIS PAYLOAD was overwritten.
```

### 3. ETR disclosure parity

The feed carries four ETR states plus three END states. The vendor's own i18n
bundle renders `ETR-NULL`, `ETR-EXP` and `ETR-ASSESSING` with **one identical
customer-facing string** ("Assessing Condition"). The public map cannot
distinguish them. The data can, and this record keeps the distinction:

```
a timestamp   an estimate is published                -> PUBLISHED
'ETR-NULL'    no estimate published                   -> NONE
'ETR-EXP'     the published estimate has passed       -> EXPIRED
'ETR-<new>'   a state the vendor added                -> UNKNOWN_<literal>
```

An unrecognised `ETR-*` literal becomes `UNKNOWN_<literal>` rather than being
folded into `NONE`. A vendor adding a fourth state must surface, not disappear.

**And the structured field and the customer string have been observed
disagreeing on the same incident.** Live on Dominion Energy VA, three incidents
in one tick carried `etr: "ETR-NULL"` — the machine field saying no estimate
exists — while `etrRange` on the same incident read, for example,
`"Today at 7:00 PM - 10:00 PM"`. Both are recorded; neither is derived from the
other. `node index.cjs incidents` prints the disagreements.

**Retracted, and not reintroduced:** an earlier version reported "17 episodes
where the feed said its own estimate had EXPIRED". `ETR-EXP` is not an
admission — it renders identically to `ETR-NULL` to a customer. `MISSED` now
requires a direct observation of an area still out while its own live estimate
had passed, measured per observation against the estimate live at that instant
rather than against the first estimate ever published. A negative control pins
that: a revised-then-met estimate must not read as missed.

### 4. Incident identity, crew status and cause — under the county roll-up

The public county report is a roll-up: *3 outages in Perquimans County*. The map
itself is not drawn from that report. It is drawn from quadkey tiles, and those
tiles carry fields the report does not have at all:

```
inc_id        the utility's own incident number - a STABLE key, which is what
              makes a per-incident duration series possible at all
crew_status   Awaiting Assignment / Dispatched / En_Route / Arrived / Working
cause         'TREE CONTACT', 'Power Line Damaged', verbatim
etrRange      the customer-facing restoration window string
geom.p        the incident location, as an encoded polyline point
```

The path, derived and then confirmed against a browser net-log because it cannot
be guessed:

```
<dataBucket>/cluster-data/<qkh>/<layerId>/<intervalId>/public/cluster-<N>/<quadkey>.json
```

`cluster_interval_generation_data` in `currentState` supplies
`cluster-data/{qkh}/<layerId>/<intervalId>`, and **`qkh` is the last three
characters of the quadkey, reversed.**

**`<N>` is per-deployment and is read, never assumed.** Measured across five
deployments in one run: Dominion and Alabama Power are `cluster-1`, Georgia
Power and Appalachian Power are `cluster-2`, Oncor is `cluster-3`. The level is
published in the deployment configuration as `info-box-title-cluster-<N>-cluster`
and is read out of hop 3 like the report filename. A deployment that does not
publish it is probed against a real 200 rather than guessed at. Depth is carried
by the **quadkey length**, not by the level number: on one Dominion area in one
generation, zoom 7 returned 5 items all still clustered with zero ids, and zoom 9
returned 9 items of which 7 carried an incident id.

Tiles are enumerated only over areas the county report **already** flags as
having an outage, and only over leaf areas — a state bbox at zoom 9 is hundreds
of tiles the county bboxes already cover. That is not an optimisation; a blind
grid crawl of a service territory would be thousands of requests per tick
against a utility's CDN.

## Four rules this tool will not bend

Each one is the difference between a record and a decoration.

**1. An unreadable feed is `NO_INPUT`, never zero outages.** "This utility is
quiet" and "we could not reach this utility" are different facts about the
world. A tool that collapses them starts lying on your behalf the first time a
feed goes down in a storm — which is exactly when feeds go down. A utility with
no successful read is reported `NEVER_READ`, not as a clean day.

This law is applied twice more in the event layer, because a 404 is ambiguous
and a missing field is not the same as a missing thing:

```
UNVERIFIED_PATH   no tile returned 200. An absent tile and a WRONG PATH both
                  return 404 (S3 NoSuchKey), so until one 200 is seen the
                  event list is null - never [], which would read as
                  "no incidents". Only after a verified 200 does a 404 on a
                  sibling tile mean the tile is empty.
CLUSTERED_ONLY    tiles verified, items present, and not one carries an
                  incident id. Measured on Oncor and Georgia Power at every
                  zoom from 9 to 13. That is an absence of incident
                  IDENTITY, not an absence of incidents, and it is reported
                  as such rather than as "0 incidents, OK".
```

**2. A missing interval is listed, never interpolated.** Duration is a range,
not a number:

```
duration_observed_minutes   hard LOWER bound. The area carried an outage at
                            the first and last observation of the episode.
duration_max_minutes        the widest it could have been: from the last
                            observation showing the area clear to the first
                            one after showing it clear again.
duration_bound              BOUNDED | UNBOUNDED_START | UNBOUNDED_END
                            | UNBOUNDED_BOTH
max_observation_gap_minutes the widest gap between two observations inside
                            the episode. 4 hours of darkness reconstructed
                            from polls 3 hours apart is a different claim
                            than the same number from 5-minute polls.
unobserved_interior_ticks   polls inside the episode that FAILED. Listed,
                            never dropped, never interpolated across.
```

An outage already running when collection began has no knowable start, so
`duration_max_minutes` is `null` and `duration_bound` says why. The tool will
not print a number it cannot support. Per-incident rows carry the same lower
bound and **no upper bound at all** — an incident can leave the enumerated tile
set while still running, so inventing a ceiling for it would be a fabrication.

**3. The chain is verified by recomputation, never by trusting a stored field.**
See the negative-control table above.

**4. Granularity is declared, never upgraded.** The county roll-up and the
cluster tiles are two different observations of the same utility, and they are
stored as two different row kinds with their own granularity and their own
coverage block. A clustered tile item carries no incident id and is never
counted as an incident. Presenting county rows as individual events would
inflate every downstream figure.

## One adapter, many utilities

A large share of US utility outage maps are not bespoke. They are **KUBRA
StormCenter** deployments, and every StormCenter answers the same four hops:

```
1. GET <utility map page>
     -> BOOTSTRAP_CONFIG: instanceId, viewId, dataBucket
2. GET /stormcenter/api/v1/stormcenters/<i>/views/<v>/currentState
     -> data.interval_generation_data, data.cluster_interval_generation_data,
        stormcenterDeploymentId
3. GET /stormcenter/api/v1/stormcenters/<i>/views/<v>/configuration/<deployment>
     -> config.reports.data.interval_generation_data[].source
        and the cluster level
4. GET <dataBucket>/<interval>/<source>
     -> the area report: state -> county, customers affected, outage count, ETR
```

Hop 3 is the one a guesser skips. The report filename is a per-deployment UUID;
it cannot be derived, only read out of the configuration the vendor serves.
Hard-coding a path observed on one utility silently 404s on every other one —
and the cluster level is the second instance of exactly that trap.

So **adding a utility on this platform costs one entry in `outage-record.json`
and no code.**

### Measured platform footprint, with its denominator

60 utility outage-map URLs were probed. The honest result:

```
candidates                60
readable                  30
unreadable                30   (7x HTTP 404, 6x HTTP 403, 17x DNS/timeout)
KUBRA StormCenter         16 of 30 readable
Esri ArcGIS                2
Google Maps                2
Mapbox                     1
no vendor marker found     9
```

**Unreadable is not evidence of absence**, and part of this census was our own
error. Half the candidate list could not be read at all, and most of those were
URL guesses from the `outagemap.<domain>` convention rather than observed
addresses — a 404 there means our guess was wrong, not that the utility has no
outage map. ComEd was recorded as an unidentified vendor because
`/outage-map` resolves to a page-not-found in their own CMS; the real path is
`/outages/experiencing-an-outage/outage-map` and **ComEd is a StormCenter
deployment.** So the "9 unidentified vendors" figure is partly bad URLs, and the
one-vendor concentration finding gets *worse*, not better. PECO, BGE, Pepco, DTE,
Eversource, FirstEnergy and We Energies are not yet re-probed against their real
nav paths, so no platform-diversity claim is made here. ComEd is now in the
configured set and reads.

ComEd also exposed a second trap: **its map page carries no `BOOTSTRAP_CONFIG`
at all** - the ids are assembled at runtime - so hop 1 cannot find them and the
adapter correctly refused rather than inventing an empty outage list. A config
entry may pin an observed `instance_id`/`view_id`. That skips hop 1 and only
hop 1: hops 2, 3 and 4 still run in full against the vendor's own responses, so
a stale id fails loudly at hop 2 instead of serving a wrong number.

This is a census of a candidate list, not of US utilities. The raw per-row
result, including provenance per candidate, is in
[`census/vendor-census.json`](census/vendor-census.json).

One of the 16 was a **false positive**, and it is worth stating because it shows
the design working: Oklahoma Gas & Electric's page carries a Kubra string but is
not a StormCenter deployment. The adapter returned
`NO_INPUT: hop1 map page had no BOOTSTRAP_CONFIG` instead of inventing an empty
outage list.

## Episode reconstruction

Against the ordered tick list for a utility, each area is in exactly one of
three states at every poll:

```
PRESENT   the poll succeeded and the area was in it        -> out
ABSENT    the poll succeeded and the area was NOT in it    -> restored
UNKNOWN   the poll returned NO_INPUT                       -> we cannot say
```

An episode is a maximal run of ticks containing at least one `PRESENT`, broken
only by an `ABSENT`. An `UNKNOWN` tick never breaks a run and never joins two —
it is recorded as an unobserved interior interval, because inferring either way
would be inventing the exact fact a user came here for.

A tick that wrote area rows but no total row is a truncated poll. It is treated
as `UNKNOWN`, never as a trusted observation.

## Schema

Each ledger row is one JSON object, append-only, hash-chained on its
predecessor and Ed25519-signed.

```jsonc
// kind: "TOTAL" - one per utility per poll. Carries the utility's own
// published totals, and is what distinguishes a quiet utility from an
// unread one. event_coverage states what the event pull could and could
// not see, so an absence of EVENT rows is never ambiguous.
{ "ts": "...", "prev": "<digest>", "kind": "TOTAL", "utility": "...",
  "states": "VA,NC", "adapter": "kubra", "status": "OK" | "NO_INPUT",
  "detail": "...", "granularity": "AREA" | "EVENT" | null,
  "source_generated": "<the feed's own timestamp>",
  "total": { "customers_affected": 731, "customers_served": 2830618,
             "outage_count": 30 },
  "event_coverage": { "status": "OK" | "PARTIAL" | "CLUSTERED_ONLY"
                               | "UNVERIFIED_PATH" | "NO_CLUSTER_TEMPLATE",
                      "level": "cluster-1", "level_source": "configuration",
                      "zoom": 9, "tiles_requested": 9, "tiles_200": 9,
                      "tiles_404": 0, "tiles_unenumerated": 0,
                      "incidents": 16 },
  "provenance": { "platform": "kubra_stormcenter", "instance_id": "...",
                  "view_id": "...", "interval_path": "...",
                  "cluster_path": "...", "report_source": "..." },
  "digest": "...", "signature": "..." }

// kind: "AREA" - one per area with a live outage at that poll. Areas with no
// outage are not written every tick; the TOTAL row carries the quiet case.
{ "ts": "...", "prev": "<digest>", "kind": "AREA", "utility": "...",
  "area": { "area_id": "BOUN|North Carolina|Perquimans|county",
            "area_name": "Perquimans", "area_kind": "county",
            "parent": "North Carolina", "customers_affected": 1,
            "customers_served": 1368, "outage_count": 1, "etr": null,
            "etr_state": "NONE", "cause": null,
            "lat": 36.19, "lon": -76.37, "bbox": [...] },
  "digest": "...", "signature": "..." }

// kind: "EVENT" - one per incident carrying the utility's own incident id,
// from the cluster tiles. A clustered tile item has no id and is not an
// incident. etr and etr_range are separate fields on purpose: they have
// been observed disagreeing.
{ "ts": "...", "prev": "<digest>", "kind": "EVENT", "utility": "...",
  "granularity": "EVENT",
  "event": { "incident_id": "40059051", "clustered": false,
             "quadkey": "032010233", "customers_affected": 1,
             "outage_count": 1, "crew_status": "Working",
             "cause": "Pending Investigation", "etr": null,
             "etr_state": "NONE",
             "etr_range": "Today at 7:00 PM - 10:00 PM",
             "lat": 36.81227, "lon": -76.38655 },
  "digest": "...", "signature": "..." }
```

`total.customers_affected` comes from the utility's own summary file, never from
summing the area rows — the state/county hierarchy would double-count.

## Who needs this

Insurers settling food-loss and business-interruption claims. Litigators
establishing how long a specific address was without power on a specific day,
who need the record to survive being challenged rather than merely to exist.
Grid analytics and reliability researchers, for whom SAIDI/SAIFI as filed is an
annual aggregate with no event-level backing anyone outside can check.
Datacenter and cold-chain operators siting against real local history.

The coverage they can buy today. The chain, the anchor refusal, the override and
pause flags, the ETR state distinction and the per-incident crew-status series
they cannot.

## Collect on a schedule

**The past cannot be backfilled** — a map that was overwritten is gone. The feed
regenerates roughly every 7–10 minutes, so **collect every 5 minutes**: at 15 a
generation goes unseen, and an unseen generation is the one thing this record
exists to prevent.

```cron
*/5 * * * * cd /path/to/outage-record && /usr/bin/node index.cjs collect >> record/cron.log 2>&1
```

A full pass over 18 utilities, county reports and event tiles included,
completes in about 40 seconds on one core. Tile fetches run in one parallel
`curl` batch for that reason: a collector slower than the feed's own generation
period does not record a series, it records a sample.

`collect` exits 0 when at least one feed read, so a single utility having a bad
day does not look like a broken collector. It exits 1 only when **every** feed
was unreadable, which is a real condition a scheduler should alert on.

## License

MIT. See [LICENSE](LICENSE).

Outage data is retrieved from each utility's own public outage map. This project
records and normalizes what those maps published, with provenance, and makes no
claim to own it. Observations are recorded as observed; no figure is adjusted,
smoothed or inferred. Nothing here asserts conduct by any utility: a published
estimate that was not met is recorded as an observation, and a `findings` gate
fails the build if conduct vocabulary reaches a rendered claim.
