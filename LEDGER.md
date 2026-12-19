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
