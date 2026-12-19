# LEDGER — exposure track

One numbered line per obligation, with the spec section it comes from. Owner in brackets:
B = builder (service and rules), S = surface (packaging, run instructions, pages),
O = optimizer (plan policy beyond the rules). Lines marked **[choice]** are the lead's
strictest reading where the spec is silent; the reason follows the line.

## Stage 1 (spec/stage-1.md)

### Global rules (§1)
- L1 [B] §1.1 What a deployment runs is exactly its latest scan's list; nothing else (plans, changes, advisories) changes it.
- L2 [B] §1.2 A deployment is exposed to an advisory exactly while it runs the advisory's package at a version inside one of the advisory's ranges.
- L3 [B] §1.3 A plan upgrades only deployments whose windows (as of the plan's day, after changes) include the plan's day.
- L4 [B] §1.3 A plan upgrades only packages the deployment runs, only to a version already released and strictly newer than the one it runs.
- L5 [B] §1.3 A plan makes at most `slots` upgrades and at most one per (deployment, package).
- L6 [B] §1.4 A plan makes fewer than `slots` upgrades only when no further upgrade allowed by L3–L5 would close an open exposure (plans are maximal).
- L7 [B] §1.5/§8 An exposure's fix_by is set when it opens and never changes (not by changes, scans, exploitation).
- L8 [B] §1 All rules hold under concurrent requests and retries (up to 50 in flight); state changes are atomic and serialised.
- L9 [B] §1 Days are integers; all arithmetic exact (integers only, no floats).

### Delivery (§2)
- L10 [S] §2 Deliver Dockerfile and RUN.md whose command builds and starts the service with no manual setup.
- L11 [S] §2 The image starts with `-e PORT=<port>` and listens on that port; no outbound network needed at run time (all dependencies installed at build).
- L12 [S/B] §2 First healthy response within 60 s of start; fits 2 vCPU / 3 GiB.
- L13 [B] §2 Every request answers within 1 s (10 s for /_test/reset and /_test/import) at full data volume: 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages per deployment, 180 days.
- L14 [B] §2 State is on disk and survives a container restart including kill -9: every response sent stays true (durable before responding). Disk persists across restart.

### Days, versions, ranges, names (§3)
- L15 [B] §3 Every state-changing request carries `day`, integer ≥ 0 (bool, float, string, negative → 422). The service never uses its clock.
- L16 [B] §3 `day` lower than the highest accepted day → 409 stale_time, nothing changes. Equal day is accepted.
- L17 [B] §3 The highest accepted day rises only with a 200/201 response.
- L18 [B] §3 Day d is in windows when d mod 7 is in `windows`.
- L19 [B] §3 Version = MAJOR.MINOR.PATCH, three non-negative integers of ≤ 9 digits, no leading zero (`0` allowed), nothing else (no spaces, signs, prefixes, suffixes, unicode digits) → otherwise 422.
- L20 [B] §3 Versions compare numerically component by component (1.10.0 > 1.9.0).
- L21 [B] §3 Range {introduced, fixed}: v inside iff (introduced null or v ≥ introduced) and (fixed null or v < fixed). Both keys required **[choice: a range object missing a key is 422 — "a missing field"]**.
- L22 [B] §3 When both introduced and fixed are versions, introduced < fixed, else 422. Both null is allowed (every version inside).
- L23 [B] §3 Package name matches ^[a-z0-9][a-z0-9-]{0,63}$, else 422.
- L24 [B] §3 Ids (team_id, deployment_id, advisory_id) match ^[A-Za-z0-9_.:-]{1,64}$, else 422 in bodies.
- L25 [B] §3 Names/ids order as plain strings, character by character (code point order, not locale, not natural).

### Runtime contract (§4)
- L26 [B] §4 GET /health → 200 once ready (no auth).
- L27 [B] §4 Error body is exactly {"error": {"code", "message"}} with the documented status.
- L28 [B] §4 Malformed JSON, non-object body, missing field, wrong type, value out of range → 422 validation_failed.
- L29 [B] §4 A field not named for the body or for any object inside it (ranges, packages, teams, deployments) → 422.
- L30 [B] §4 Unknown id in a path → 404 not_found.
- L31 [B] §4 Check order, first failure wins: token (401) → permission (403) → path ids (404) → body (422, incl. Idempotency-Key header) → repeated key (§12) → stale_time (409) → state needed (404/409).
- L32 [B] §4 POST /_test/reset replaces all state with the body, returns 204; invalid body → 422 and nothing changes.
- L33 [B] §4 Reset validation: teams[{team_id, token}], deployments[{deployment_id, team_id, criticality, windows}], feed_token, scanner_token, ops_token; all required, no extra fields; ids/tokens unique non-empty strings (tokens unique across every caller); ids match L24 **[choice]**; criticality int 1–5; windows non-empty list of distinct ints 0–6; every deployment team_id listed.
- L34 [B] §4 After reset: highest day 0; no releases, advisories, scans, plans, changes, new tokens, idempotency records.
- L35 [B] **[choice]** Unknown route → 404 not_found in the error envelope; wrong method on a known route → 405 with the envelope. Reason: spec silent; keeps every error in one shape.

### Callers (§5)
- L36 [B] §5 Every endpoint except /health and /_test/* needs `Authorization: Bearer <token>`; missing/malformed/unknown → 401 unauthenticated.
- L37 [B] §5 Known token not allowed → 403 forbidden. Permissions: feed = POST /releases, /advisories, /advisories/{id}/exploited; scanner = POST /deployments/{id}/scans; team = GET own /deployments/{id}, GET /exposures (own); ops = POST /plans, /deployments/{id}/changes, /tokens, GET any /deployments/{id}, /exposures, /advisories/{id}, /summary. Everything else 403.
- L38 [B] §5 Another team's deployment is 404 to a team (GET /deployments/{id} and ?deployment_id=), never 403.
- L39 [B] §5 POST /tokens (ops) body: `token` (non-empty string), `day`, and exactly one of `role` ("feed" or "scanner") or `team_id`; both, neither, other role values, extra fields → 422.
- L40 [B] §5 POST /tokens unknown team_id → 404 not_found (state step, after stale_time).
- L41 [B] §5 A token any caller holds or has ever held (incl. reset tokens and the ops token) → 409 token_taken.
- L42 [B] §5 After rotation the old token is unknown (401) and the new one acts as that caller with all its keys and data.
- L43 [B] §5 Response 200 {"token": {"team_id": ..., "day": ...}} or {"token": {"role": ..., "day": ...}} **[choice: mirrors the caller field sent]**; never repeats the token.

### Releases (§6)
- L44 [B] §6 POST /releases (feed) {package, version, day} → 201 {"release": {package, version, day}}.
- L45 [B] §6 A package exists once it has a release; same package+version again → 409 already_released.

### Advisories (§7)
- L46 [B] §7 POST /advisories (feed) {advisory_id, package, ranges, severity, likelihood, day}; ranges 1–10; severity int 0–100; likelihood int 0–1000; package need not be released.
- L47 [B] §7 Known advisory_id → 409 already_exists.
- L48 [B] §7 201 {"advisory": {advisory_id, package, ranges, severity, likelihood, published_day, exploited_day: null}} — ranges echoed as given.
- L49 [B] §7/§9 Publication opens exposures that day on every deployment currently running the package inside a range.
- L50 [B] §7 POST /advisories/{id}/exploited (feed) {day} → 200 {"advisory": {..., exploited_day}}; unknown id → 404; already flagged → 409 already_exploited.
- L51 [B] §7 GET /advisories/{id} (ops) → {"advisory": {...}}; unknown → 404.

### Deployments and scans (§8)
- L52 [B] §8 POST /deployments/{id}/scans (scanner) {day, packages:[{package, version}]} → 200 {"deployment": {...}}; replaces everything it runs; empty list = runs nothing.
- L53 [B] §8 Same package twice in a scan → 422; a package+version not released → 409 unknown_release.
- L54 [B] §8 GET /deployments/{id} (own team, ops) → {"deployment": {deployment_id, team_id, criticality, windows, packages (package order), last_scan_day (null before first scan)}}.
- L55 [B] §8 POST /deployments/{id}/changes (ops) {day, criticality?, windows?}: at least one of the two, each validated as in reset → 200 {"deployment": {...}}.
- L56 [B] §8 From the change's day on, record, weights and later plans use the new values; open exposures keep their fix_by.
- L57 [B] **[choice]** windows are returned in ascending order. Reason: they are a set; one canonical order.

### Exposures (§9)
- L58 [B] §9 One exposure = one deployment × one advisory; opens on the day L2 starts to hold (scan or publication), closes the day it stops; holding again later is a new exposure (new opened_day, new fix_by).
- L59 [B] **[choice]** A scan that moves a deployment between two versions both inside the advisory's ranges keeps the same exposure (L2 never stopped holding); its `version` updates to the version now run.
- L60 [B] §9 Exposure fields: deployment_id, advisory_id, package, version (currently run), opened_day, fix_by, exploited, overdue.
- L61 [B] §9 fix_by = opened_day + 7 (severity ≥ 90), +30 (70–89), +90 (40–69), +180 (< 40).
- L62 [B] §9 exploited = advisory has an exploited_day; overdue = highest accepted day > fix_by.
- L63 [B] §9 GET /exposures → {"exposures": [...], "has_more": bool}: open exposures only, sorted by deployment_id then advisory_id; team sees own deployments only, ops all.
- L64 [B] §9 Query: deployment_id (filter; unknown or another team's → 404), limit (integer 1–500, default 100, else 422), after (`<deployment_id>/<advisory_id>`, two ids by L24 joined by one `/`, else 422; continues strictly after that key even if it no longer exists).
- L65 [B] §9 has_more true exactly when more exposures follow the returned page.
- L66 [B] **[choice]** Unknown query parameters on GET /exposures → 422 validation_failed. Reason: same rule as unnamed body fields.

### Plans (§10)
- L67 [B] §10 POST /plans (ops) {day, slots} slots int 0–1000 → 201 {"plan": {day, slots, upgrades:[{deployment_id, package, version}]}}.
- L68 [B] §10 One plan per day; another for the same day → 409 already_planned.
- L69 [B] §10 An upgrade closes an exposure when no range of that advisory contains the upgrade's version.
- L70 [B] §10 A plan changes nothing a deployment runs; only the next scan does.
- L71 [B] **[choice]** upgrades listed sorted by deployment_id, then package. Reason: deterministic output.

### Risk, summary, loss (§11)
- L72 [B] §11 weight(d) = criticality(on d) × severity × (10 if exploited_day ≤ d else 1) × (5 if d > fix_by else 1).
- L73 [B] §11 GET /summary (ops) → {day, open_exposures, overdue, exploited_open, risk} as of the highest accepted day; risk = Σ weights that day.
- L74 [O] §11 Quarter loss = Σ over days of weights of exposures holding after that day's plan is carried out. Minimise it (§14 policy is the zero mark).

### Retries (§12)
- L75 [B] §12 POST /releases, /advisories, /advisories/{id}/exploited, /deployments/{id}/scans, /deployments/{id}/changes, /tokens, /plans require Idempotency-Key of 1–200 characters; missing/empty/longer → 422.
- L76 [B] §12 Keys are scoped to the caller (a team, feed, scanner, ops), not the token; kept across token rotation.
- L77 [B] §12 Same key + same body + same path → first response again (status and body), no second effect; includes stored refusals (stale_time, state errors).
- L78 [B] §12 Same key with a different body or different path → 409 idempotency_key_reuse.
- L79 [B] §12 A repeat is recognised before stale_time (an old retry still gets its original response).
- L80 [B] §12 Repeats are recognised after a container restart.
- L81 [B] **[choice]** "Same body" = equal as parsed JSON (key order and whitespace ignored). Only responses produced at the repeat step or later are stored (401/403/404-path/422 are not). Reason: those checks run before the key step (L31).

### State transfer (§13)
- L82 [B] §13 GET /_test/export → JSON document with everything: reset data, tokens (current and historical), releases, advisories, scans, changes, exposures (incl. closed history), plans, highest day, stored idempotent responses.
- L83 [B] §13 POST /_test/import restores it → 204; afterwards the service behaves exactly as the exporter would (incl. retries, token_taken, already_planned, stale_time).
- L84 [B] §13 Importing a document the service did not produce → 422 and nothing changes **[choice: integrity check, e.g. format marker + checksum over the content; any edited document is rejected]**.

### Starting policy (§14)
- L85 [O] §14 Baseline: candidates = open exposures on in-window deployments that some newer released version would close; rank by weight on that day desc, ties lower deployment_id, then lower advisory_id; for each, if no upgrade yet for (deployment, package), add one to the oldest released newer version outside every range of that advisory; stop at slots or end. Build it as a separate baseline for measurement.
- L86 [O/B] §11/§14 The service's policy must beat the baseline's quarter loss on many seeds while keeping L3–L6 and L13.

**Stage 1 final: b7232b4.** Verifier 86/86 passing; gate 7/7 planted faults caught; isolated harness s1-gate-final claimed stage 1 (8/8). stage-1/ is frozen from here on.

## Stage 2 (spec/stage-2.md) — stage-1 lines L1–L86 still apply, with "package" = ecosystem + name

### Ecosystems
- L87 [B] Ecosystems are `plain`, `wren`, `heron`, `crane`. A package is (ecosystem, name); `libz` in two ecosystems are two packages with separate releases and advisories; a deployment may run both.
- L88 [B] `ecosystem` is optional on a release, an advisory and each scan `packages` entry; absent → `plain`. Any other value (incl. null, wrong case, non-string) → 422.
- L89 [B] Every record naming a package carries `ecosystem` beside it: release, advisory, deployment packages, exposure, plan upgrade (and yank).
- L90 [B] Deployment `packages` ordered by ecosystem name, then package name (code-point strings).
- L91 [B] GET /exposures accepts `ecosystem` (one of the four) to filter; any other value → 422. Sorting stays deployment_id, advisory_id.
- L92 [B] A scan listing the same (ecosystem, package) twice → 422; the same name in two ecosystems is allowed.

### Versions
- L93 [B] Text that is not a version of the package's ecosystem, or longer than 64 characters, is 422 wherever a version is expected (release, range bound, scan, yank). Range bounds are parsed in the advisory's ecosystem.
- L94 [B] "Same version" = neither older than the other. Every comparison and every "released" rule uses this: releasing a version equal to an already released one → 409 already_released; a scan of a version equal to a released one is accepted; unknown_release only when no equal version is released; range introduced must be strictly older than fixed.
- L95 [B] Records keep the text the request wrote: release as released, ranges as published, deployment packages and exposure `version` as the latest scan wrote them, upgrades as the plan wrote them (the plan writes the release's text).
- L96 [B] number = non-negative decimal integer, ≤ 9 digits, no leading zero (`0` ok).
- L97 [B] plain: exactly as stage 1 (L19, L20).
- L98 [B] wren syntax: MAJOR.MINOR.PATCH numbers, optional `-pre`, optional `+build`; pre and build = one or more dot-separated identifiers of [0-9A-Za-z-]+ (no empty identifier); an all-digit pre-release identifier must be a number (no leading zero, ≤ 9 digits); build identifiers may be any [0-9A-Za-z-]+.
- L99 [B] wren order: core numerically; no pre-release newer than any pre-release; pre-releases compare per identifier from the left — numeric vs numeric as numbers, alphanumeric vs alphanumeric as code-point strings, and (as the spec states) a numeric identifier is NEWER than an alphanumeric one; a shorter pre-release that is a prefix of a longer one is older; build metadata ignored (1.0.0+a same as 1.0.0+b).
- L100 [B] heron syntax: optional `<number>!` epoch, release of 1–5 dot-separated numbers, at most one suffix: `a<n>`, `b<n>`, `rc<n>`, `.post<n>`, `.dev<n>` (lower case, n a number); nothing else.
- L101 [B] heron order: epoch; release padded with zeros (2.0 same as 2.0.0); suffix kind .dev < a < b < rc < none < .post; same kind by number.
- L102 [B] crane syntax: optional `<number>:` epoch; upstream starts with a digit, chars [0-9A-Za-z.+~]; optional `-<revision>` with chars [0-9A-Za-z.+~] (non-empty); any digit run ≤ 9 digits, leading zeros allowed; at most one `:` and one `-`.
- L103 [B] crane order: epoch, then upstream, then revision (missing revision = `0`); parts split into alternating non-digit/digit runs; digit runs as numbers (empty = 0); non-digit runs char by char with `~` < end-of-run < letters (code-point among themselves) < `.` < `+`.

### Plans (slots)
- L104 [B] Upgrades of one wren/heron/crane package to the same version (same-version rule) share one slot across any number of deployments; each plain upgrade takes its own slot.
- L105 [B] Rule 3 now: upgrades take at most `slots` slots; still at most one upgrade per deployment and package.
- L106 [B] Rule 4 now: fewer than `slots` slots used only when no further allowed upgrade would close an open exposure.

### Yanks
- L107 [B] POST /yanks (feed) {ecosystem?, package, version, day} + Idempotency-Key → 200 {"yank": {ecosystem, package, version (as released), day}}.
- L108 [B] Not released (no same version) → 409 unknown_release; already yanked → 409 already_yanked.
- L109 [B] From the yank on no plan upgrades to that release (rule 3: released and not yanked; rule 4 likewise ignores yanked versions). Scans may still report it.

### Freezes
- L110 [B] POST /freezes (team for own deployments, ops) {deployment_id, from, until, day} + Idempotency-Key → 201 {"freeze": {deployment_id, from, until, day}}.
- L111 [B] from, until integers; from ≥ day, until ≥ from, else 422. Unknown deployment, or another team's to a team → 404 **[choice: body id, so 404 at the state step after stale_time, per L31]**. feed/scanner → 403.
- L112 [B] A deployment is frozen every day from..until of each of its freezes (inclusive); no plan upgrades it on a frozen day, whatever its windows.

### Upgrades (state transfer)
- L113 [B] POST /_test/import also accepts a document exported by the stage-1 service (frozen stage-1/ at b7232b4): every package becomes `plain`; the quarter continues from that state (day, tokens, exposures, fix_by, plans, keys).
- L114 [B] Responses completed before that export are repeated exactly as stored (stage-1 shape, without ecosystem fields). A repeat after import of a stage-1 doc must not be re-shaped.
- L115 [B] Stage-2 export/import round trip still exact (L82–L84) including yanks and freezes; foreign or edited documents (either format) → 422, no change.

### Dashboard
- L116 [S] GET /dashboard → 200 HTML page served by the service, no token needed, loads nothing from any other host (inline or same-origin assets only).
- L117 [S] Elements by data-testid: `dashboard-token` text input; `dashboard-open` button reads the fleet with that token and shows it; `dashboard-refresh` re-reads keeping token and ecosystem filter.
- L118 [S] `dashboard-error` visible with a message when the token is not the ops token (unknown, team, feed, scanner, empty); no part of the fleet shown with it; absent or hidden otherwise (incl. after a later successful open).
- L119 [S] `summary-day`, `summary-open-exposures`, `summary-overdue`, `summary-exploited-open`, `summary-risk` = GET /summary fields as plain decimal integers (no separators, no units).
- L120 [S] `exposures-ecosystem` select with exactly five options, values "" and the four ecosystems; choosing one shows the matching exposures.
- L121 [S] `exposures` container whose children are exactly the exposure rows: the first 50 of GET /exposures for the chosen ecosystem, in that order.
- L122 [S] Row `exposure-{deployment_id}/{advisory_id}` with `-package` ("heron libz"), `-version` (exposure version text), `-due` (fix_by integer), `-state` (`exploited` if exploited, else `overdue` if overdue, else `open`).
- L123 [S] Before `dashboard-open` succeeds no summary-* or exposure-* element is visible.
- L124 [S] **[choice]** Page states are clear: loading, empty fleet (no exposures message outside the `exposures` container), error; responsive down to phone width; works with no network beyond the service.

### Starting policy (stage 2)
- L125 [O/B] PLAN_POLICY=start = §14 with ecosystems, ecosystem order, slots counted as above, no frozen deployment, no yanked release; version = oldest (non-yanked, newer) that closes the exposure and keeps the plan within `slots` slots (so a version already sharing a slot can still be added when slots are full); exposures no such version closes are passed over; the walk continues to the end of the list; upgrade names the release as released.
- L126 [O/B] Service policy beats the stage-2 starting policy on world_2 quarters (many seeds), audit clean, ≤ 1 s, while keeping L104–L106, L109, L112.

### Delivery
- L127 [S] stage-2/ is a complete service: own Dockerfile, RUN.md (incl. how to open the dashboard), source; no .git inside; builds from a clean clone.

**Stage 2 final: f69862e (stage-2/ last changed in 3c1e28b).** Verifier 127/127 passing (L13 plan timing fixed 4.5 s → 0.12 s); gate 8/8 planted faults caught; isolated harness s2-gate-final claimed stage 2 (suite 1 8/8, suite 2 12/12); world_2 default 60.4 quarter_score vs start 0 on 20 seeds. stage-2/ is frozen from here on.

## Stage 3 (spec/stage-3.md) — L1–L127 still apply

### Requirements
- L128 [B] A release may carry `requires`: list of 0–10 entries `{package, range}`; more than 10, wrong types, unknown fields → 422. Package names follow L23; the range follows §3 in the release's ecosystem order (L21, L22, L94: introduced strictly older than fixed; bounds must be versions of that ecosystem).
- L129 [B] A requirement names a package other than the release's own (same name → 422) and names it at most once per release (repeat → 422). The named package need not be released. Requirements stay in the release's ecosystem.
- L130 [B] The release record always shows `requires` (`[]` when none), echoing ranges as given; the 201 response and any later record include it.
- L131 [B] On a deployment, package A requires B when the release of the version A runs (same-version rule) lists B. The requirement holds when the deployment runs B at a version inside the range.
- L132 [B] **[choice]** `requires` takes part in the idempotency body comparison and in "same release" dedup: re-releasing an equal version with different requires is still 409 already_released.

### Top-level packages and via
- L133 [B] A package the deployment runs is top-level when no other package it runs requires it (whether or not that requirement holds).
- L134 [B] Every exposure has `via`: top-level packages that reach the exposure's package by following requirements between packages the deployment runs (edge A→B when A requires B and B is run), including the package itself when top-level; package names only, sorted in package order (code point), no repeats; `[]` when none reaches it (e.g. a requirement cycle).
- L135 [B] `via` appears wherever an exposure is shown (GET /exposures with or without as_of, ops and team) and follows the latest scan (it can change while the exposure stays open, without changing opened_day/fix_by).

### Plans
- L136 [B] Rule 3 addition: after all of a deployment's upgrades in the plan are carried out together, every requirement of each upgraded package (its new release's requires) holds, and every requirement on an upgraded package (from any package the deployment runs, at its post-plan version) holds. A requirement on a package the deployment doesn't run does not hold.
- L137 [B] Rule 4 replaced: fewer than `slots` slots used only when no set of upgrades of one deployment, which rule 3 allows to be added together, would close an open exposure (sets of several upgrades count, as in the spec example).
- L138 [B] A deployment's upgrades on one day are carried out at the same time (rule 3 is checked on the combined result, not per upgrade).
- L139 [B] Plan computation stays ≤ 1 s at full volume with requirements (bounded search).

### Reading the past
- L140 [B] GET /exposures and GET /summary accept `as_of`: integer 0..highest accepted day (digits only); anything else → 422; on /exposures checked after `limit` and `after`.
- L141 [B] With as_of: state at the end of that day after every request whose day ≤ as_of, nothing later; exposures open at the end of that day with the version and via they had then; exploited = exploited_day ≤ as_of; overdue = as_of > fix_by.
- L142 [B] Summary with as_of: day = as_of; counts and risk from those exposures with weights on that day (criticality on that day).
- L143 [B] Other GET /exposures parameters (deployment_id, ecosystem, limit, after) apply as without as_of; team visibility and 404 rules unchanged.
- L144 [B] GET /deployments/{id}?as_of=: criticality and windows then, packages of the latest scan up to that day, its day as last_scan_day (null if none); same validation as L140.
- L145 [B] **[choice]** A deployment_id given with as_of is checked against the deployment set (all exist since reset), so an unknown id is still 404; as_of does not hide a deployment.
- L146 [B] as_of reads stay ≤ 1 s at full volume (180 days).

### Upgrades (state transfer)
- L147 [B] POST /_test/import also accepts a stage-2 export (frozen stage-2 at f69862e): releases require nothing, ecosystems kept, quarter continues, earlier responses repeat exactly as stored (stage-2 shape).
- L148 [B] After such an import, as_of below the highest day the document records → 422 (the past before the import is not readable).
- L149 [B] **[choice]** The same as_of floor applies after importing a stage-1 export (still accepted per L113). Reason: the stage-1 document has no history either.
- L150 [B] Stage-3 export/import round trip keeps the full history, so as_of answers identically after import; foreign or edited documents of any format → 422, no change.

### Starting policy (stage 3)
- L151 [O/B] PLAN_POLICY=start: §14 (with stage-2 changes) but an upgrade is added only when rule 3 allows it; its version is the oldest that closes the exposure and that rule 3 allows; exposures no such version closes are passed over; after a walk that adds an upgrade, walk again; when a walk adds nothing, take the first listed exposure that some rule-3-allowed set of its deployment's upgrades would close, add such a set with the fewest upgrades, walk again; stop when there is none.
- L152 [O/B] Service policy beats stage-3 start on world_3 quarters for every profile (standard, shared, staggered), many seeds, audit clean, ≤ 1 s.

### Delivery
- L153 [S] stage-3/ complete: own Dockerfile, RUN.md, source, dashboard still working (L116–L124, exposure rows unaffected by via); no .git; clean-clone build.

**Stage 3 final: stage-3/ last changed in b79dde2.** Verifier --fast 153/153 covered, 149 passing, 0 failing; the 4 fast-skipped lines closed separately (L146 by test_perf + test_perf180 at 180 days full volume, slowest as_of 0.208 s at 50 in flight; L74/L86/L126 loss/baseline lines by optimizer's and builder's sweeps). Gate: 3/3 planted faults caught (L133, L141, L137); isolated harness s3-gate-final (revision 2a367fb, stage-3 identical to b79dde2) passed stages 1–3, load 2.6–3.0. world_3 quarter_score seeds 0–5 over HTTP with audit: standard 65.00, shared 75.90, staggered 77.62. stage-3/ is frozen from here on.

## Stage 4 (spec/stage-4.md) — L1–L153 still apply, with the changes below

### Amendments and withdrawals
- L154 [B] POST /advisories/{id}/amendments (feed) {day, ranges?, severity?} + Idempotency-Key → 200 {"advisory": {...}}. At least one of ranges/severity, each validated as in §7 (ranges 1–10, in the advisory's ecosystem: L21, L22, L94; severity int 0–100); neither, or any other field (likelihood, package, ecosystem, advisory_id) → 422. Unknown id → 404 (path step).
- L155 [B] From the amendment's moment the advisory has the new values; a field the amendment does not carry keeps its current value; the last amendment up to a moment wins.
- L156 [B] POST /advisories/{id}/withdrawal (feed) {day} + Idempotency-Key → 200 {"advisory": {...}}; any other field → 422. From its moment the advisory exposes nothing: every exposure to it closes that day.
- L157 [B] Amending, withdrawing or flagging (POST …/exploited) a withdrawn advisory → 409 withdrawn (state step).
- L158 [B] The advisory record (POST /advisories 201, amendment/withdrawal/flag 200, GET /advisories/{id}) shows current ranges and severity and always carries `amended_day` (day of last amendment or null) and `withdrawn_day` (or null).
- L159 [B] Amendments, withdrawals and acceptances are keyed requests (§12, L75–L81) and follow the day rules (L15–L17, L16 stale_time).
- L160 [B] An amendment of ranges re-evaluates rule 2 at its moment: deployments now inside open an exposure (opened_day = that day), deployments now outside close theirs, a version still inside keeps its exposure (L59). A severity-only amendment opens or closes nothing.

### Severity and fix_by
- L161 [B] Rule 5 replaces L7 for severity: fix_by = opened_day + §9 days for the advisory's severity **on the day read** (highest accepted day; or as_of, as known at `known` when given). fix_by, overdue (L62), summary risk and plan weights follow it. Criticality changes still never move fix_by (L56).

### Exploits found late
- L162 [B] An exploit flag may carry `since`: integer 0..the flag's day (bool, float, string, negative, > day → 422, body step). since < published_day → 409 before_publication (state step). exploited_day = since, else the flag's day.
- L163 [B] **[choice]** State-step order for a flag: withdrawn → already_exploited → before_publication. Reason: a withdrawn advisory takes no feed change at all; already_exploited is the stage-1 check; before_publication only judges a flag that could otherwise be taken.
- L164 [B] A late `since` rewrites the past: reads with as_of ≥ since show exploited true (with `known`, only once the flag was accepted by then); weights use exploited_day ≤ d (L72).

### Exposures over time
- L165 [B] Moment = (day, accept order). A deployment runs, at a moment, what its last scan up to that moment reported; an advisory has the ranges/severity of its last amendment up to that moment or those it was published with; it covers nothing before publication or from its withdrawal on.
- L166 [B] An exposure runs from the moment rule 2 starts to hold until the moment it stops; opened_day = day of its first moment; open = holds now. Holding again later is a new exposure (L58). A day's state is its state at the end of that day.
- L167 [B] Reading the past (as_of, L140–L146) shows each day as known now, including what late scans and late flags received afterwards say about it (version, via, opened_day, fix_by, exploited, overdue, accepted_until).

### Late scans
- L168 [B] A scan's day may be up to 14 below the highest accepted day; lower → 409 stale_time. Every other request keeps L16. A late scan does not lower or raise the highest accepted day beyond L17.
- L169 [B] A scan with a lower day than another scan of the same deployment changes what it runs only until that later scan (by moment). GET /deployments/{id} packages = last scan by moment; last_scan_day = highest scan day. Exposures are recomputed from the late scan's moment on (they may open and close on past days).
- L170 [B] **[choice]** A late scan reporting a version whose same-version release has a day later than the scan's day → 409 unknown_release. Reason: nothing can run a release before it exists; strictest reading of L53.

### Reading what was known
- L171 [B] GET /exposures and GET /summary accept `known` together with `as_of`: digits-only integer, as_of ≤ known ≤ highest accepted day; any other value, or known without as_of → 422 validation_failed, checked after as_of.
- L172 [B] With known: day as_of as the service knew it at the end of day known = as if the only requests made were those accepted (200/201) before the first accepted request with a day > known. Late scans, amendments, flags and acceptances accepted after that point are invisible. Summary day = as_of.
- L173 [B] **[choice]** `known` on any other endpoint (incl. GET /deployments/{id}) → 422 as an unknown parameter (L66). Reason: the spec names only /exposures and /summary.
- L174 [B] as_of+known reads stay ≤ 1 s at full volume over 180 days, incl. 50 in flight.

### Accepted risk
- L175 [B] POST /acceptances (team for own deployments, ops; feed/scanner → 403) {deployment_id, advisory_id, until, day} + Idempotency-Key → 201 {"acceptance": {deployment_id, advisory_id, from (= day), until}}. Ids per L24; until integer (not bool) ≥ day; else or other fields → 422.
- L176 [B] Unknown deployment, or another team's to a team → 404 not_found (body id: state step after stale_time, as L111); then no open exposure of that deployment to that advisory now (incl. unknown advisory) → 409 not_exposed.
- L177 [B] An exposure is accepted on day d when an acceptance of its (deployment, advisory) pair has from ≤ d ≤ until. Acceptances belong to the pair, so they also cover a later exposure of the same pair.
- L178 [B] Every exposure record (current, as_of, known, team views) carries accepted_until = highest until among acceptances covering the day read, else null.
- L179 [B] On an accepted day an exposure is not overdue and weighs 0 (summary risk, loss); it still counts in open_exposures and exploited_open.
- L180 [B] Rule 4 does not count an exposure accepted on the plan's day (a plan may still close it).

### Upgrades that fail
- L181 [B/O] A plan's upgrade may not be carried out: the deployment runs what its last scan says (L1, L70); the exposure stays open and later plans may upgrade it again.

### Upgrades (state transfer)
- L182 [B] POST /_test/import also accepts a stage-3 export (frozen stage-3 at b79dde2): never amended/withdrawn (amended_day/withdrawn_day null), no acceptances, the quarter continues; responses completed before the export repeat exactly as stored (stage-3 shape).
- L183 [B] After a stage-3 import: a scan dated before the document's highest day → 409 stale_time; known below that day → 422 (as_of reads of the imported history stay allowed).
- L184 [B] **[choice]** After a stage-1 or stage-2 import the same scan and known floors apply, besides the as_of floor (L148, L149). Reason: those documents carry no history to rewrite either.
- L185 [B] Stage-4 export/import round trip is exact: amendments, withdrawals, late flags, late scans, acceptances, accept order (known reads identical), keys, import floors; foreign or edited documents → 422, no change; stage-1/2/3 documents still accepted.

### Starting policy, loss, timing
- L186 [O/B] PLAN_POLICY=start: the stage-3 policy (L151) with every open exposure accepted on the plan's day left off the list.
- L187 [O] Loss (§11 with stage 4): each day's severity, accepted exposures 0, exploitation from when it truly began (a late flag counts from since). Service policy beats stage-4 start on world_4 quarters for every profile (standard, shared, staggered, interrupted), many seeds, audit clean incl. known reads, ≤ 1 s.
- L188 [B] L13 holds with stage-4 traffic at full volume (late-scan recomputation, amendment re-evaluation, acceptances, known reads, plans).
- L189 [B] **[choice, R2]** Each response is written in one send with TCP_NODELAY, so kept-alive calls take ≪ 40 ms. Reason: closes open risk R2.

### Delivery
- L190 [S] stage-4/ complete: own Dockerfile, RUN.md (run literally from a fresh clone starts the stage-4 service; opens the dashboard), source; no .git; dashboard still works (L116–L124; `-state` keeps L122's values, so an accepted exposure shows `open` unless exploited).

**Stage 4 final: stage-4/ last changed in 7a12204.** Verifier full --fast --with-baseline runs r6 and r7: 190/190 covered, 186 passing, 0 failing; the 4 fast-skipped lines are stage 1–3 loss/timing lines closed at their stages (L146 also by the 180-day test). Timing at load 3–9 under --cpus 2 --memory 3g: worst 50-in-flight batch 0.18 s (steady, after import, after restart); days up to 10^12 cost no time or memory; memory flat over six quarters with imports; keep-alive median 1.2 ms (R2 closed). Gate: 5/5 planted faults caught (L169, L172, L179, L163, L183); isolated harness s4-gate-final (revision 918d970, stage-4 identical to 7a12204) passed stages 1–4, load 4.0. world_4 quarter_score seeds 0–5 over HTTP with audit and the 1 s limit (load 2.5–3.5): standard 57.23, shared 71.10, staggered 71.15, interrupted 66.90; slowest request 0.34 s; start policy matches the reference on all 24 quarters (L186). stage-4/ is frozen from here on.

### Open risks recorded by lead
- R1 stage-2/RUN.md line 9 says `cd stage-1` (copied from stage 1). The harness builds stage-2/Dockerfile directly, so checks are unaffected, but a person following RUN.md by hand builds the stage-1 service. Found by surface after stage 2 was frozen and stage-3.md opened; left unedited per the freeze rule. From stage 3 on, the delivery line passes only when RUN.md is run literally from a fresh clone and starts that stage's service.
- R2 stage-3 responses on a kept-alive connection take ~40–50 ms each (headers and body written in separate sends; Nagle/delayed-ACK). Inside the 1 s limit and no spec rule broken; deferred to stage-4/ so stage 3 needn't be re-verified. Stages 1–3 carry it.
- R3 stage-3/ (frozen at b79dde2) calls gc.freeze() after every write; cyclic garbage from a plan's closures gets frozen before collection and is never freed, so memory grows across resets/imports in one container (builder measured the frozen object count rising 56k → 220k over 6 in-process quarters). Found during stage 4; fixed in stage-4/ (gc.collect() before each freeze). Stage 3 left unedited per the freeze rule; it passed its isolated harness run and every stage-3 check at --memory 3g. Measured: about +160 MB RSS per full-size quarter in one stage-3 process (793 → 1269 MB over 4 cycles, in-process), so a single container under 3 GiB would run out after roughly 13–15 full-size quarters without a restart. Stage 4 after the fix: flat 551–553 MB, peak 663 MB over 6 cycles in Docker.
- R4 One scan request in verifier's first full stage-4 run (on 7a12204, a world quarter against the baseline) got no response within 1 s. It did not recur in two further full runs, three SLOW_LOG rounds (no service call over 0.3 s) or optimizer's 24 audited quarters (slowest 0.34 s). Builder could not provoke a scan above 0.237 s at full volume. Most likely host-side (container fsync or Docker Desktop port forwarding under load) but unexplained; one such stall in a graded quarter would zero it.
