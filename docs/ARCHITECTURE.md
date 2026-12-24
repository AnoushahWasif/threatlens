# Architecture (v1)

First version, written before any code. It will change as the build teaches me things, and each change gets a line under "Decisions".

## Context

```mermaid
flowchart LR
    U[Developer / security reviewer] -->|browser| TL[ThreatLens]
    TL -->|package + version| OSV[OSV.dev API]
    TL -->|CVE ids| EPSS[FIRST EPSS API]
    TL -->|daily catalogue| KEV[CISA KEV feed]
    TL -->|architecture text| LLM[LLM API]
    TL -->|public repo lockfiles| GH[GitHub API + raw files]
```

ThreatLens only reads from outside services (including public GitHub repos, by name). It never sends a user's code anywhere: only package names and versions go to OSV, CVE ids to EPSS, and the architecture description the user wrote to the LLM.

## Containers

```mermaid
flowchart TB
    subgraph Browser
        WEB[Next.js app]
    end
    subgraph AWS
        CF[CloudFront + S3<br/>static web]
        COG[Cognito<br/>user pool]
        APIGW[API Gateway]
        API[API Lambda<br/>FastAPI]
        Q[SQS scan queue]
        W[Worker Lambda<br/>ingest, OSV, EPSS, KEV, scoring]
        DB[(DynamoDB<br/>projects, scans, threat models)]
        S3U[(S3<br/>uploads, findings)]
        SM[Secrets Manager<br/>LLM API key]
    end
    WEB --> CF
    WEB -->|sign in| COG
    WEB -->|JWT| APIGW --> API
    API --> DB
    API -->|upload| S3U
    API -->|enqueue scan| Q --> W
    W -->|read upload, write findings| S3U
    W -->|scan status| DB
    API -->|threat-model draft| SM
```

| Container | Responsibility |
|-----------|----------------|
| Web (Next.js) | Project list, findings table, dashboard, threat-model editor |
| API (FastAPI on Lambda) | Auth check, CRUD for projects/findings/threats, starts scans, calls the LLM for drafts |
| Worker (Lambda, SQS-triggered) | Parses the SBOM, queries OSV, enriches with EPSS + KEV, computes the risk score, writes findings |
| DynamoDB | One table, partitioned by user, so a user can only ever query their own items. Layout below |
| S3 (uploads) | Raw SBOM files, private bucket, short-lived presigned URLs |
| Cognito | Sign-up/sign-in, issues JWTs that API Gateway checks |

Local development runs the API and worker as plain processes, with an in-memory queue and either the in-memory store or DynamoDB Local, so no AWS account is needed to work on it.

### DynamoDB layout (Day 13)

| pk | sk | Item |
|----|----|------|
| `USER#<sub>` | `TM#<id>` | A threat model with its threats, as one JSON body, plus `ver` (version) and the draft lease (`draft_until`, `draft_lease`) |
| `USER#<sub>` | `PROJECT#<id>` | A project, as JSON |
| `USER#<sub>` | `COUNTS` | `threat_models` and `projects` counts, for the per-user caps |
| `USER#<sub>` | `SCAN#<project>#<id>` | A scan's status and counts, as JSON with `ver`. Its upload and findings are files in S3 |

A project item also carries `latest_scan` and `latest_scan_at` outside its body: the newest finished scan, which only ever moves forward.

Access patterns: get one item by key (strongly consistent read), list a user's projects (Query on `pk` with `begins_with(sk, "PROJECT#")`, every page followed), create (transaction: counter below cap + put if new), change (update if `ver` still matches). Nothing scans the table. The owner's `sub` is never stored in a body; it's the key.

## Data flow: a scan

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as API
    participant S as S3
    participant Q as SQS
    participant W as Worker
    participant D as DynamoDB
    B->>A: upload SBOM / lockfile (POST /projects/{id}/scans)
    A->>A: parse it (bad file = 422 now)
    A->>S: raw file
    A->>D: scan "queued"
    A->>Q: ids only
    A-->>B: 202 + scan
    Q->>W: message (at least once)
    W->>D: claim: queued to running (versioned)
    W->>S: read file, parse again
    W->>W: OSV, EPSS, KEV, score
    W->>S: findings JSON
    W->>D: scan "done", project's latest_scan
    B->>A: poll scan / get findings
```

## Risk score

```
risk       = 100 × likelihood × severity weight
likelihood = 1.0 if the CVE is in CISA KEV, else its EPSS probability
weights    = critical 1.0, high 0.75, medium 0.5, low 0.25, unknown 0.5
```

A bug with several CVE aliases takes the highest EPSS of them, and counts as in KEV if any of them is. Findings are sorted by risk, then severity. A finding with no EPSS score that is not in KEV is left **unscored** (shown after the scored ones), because "no data" is not "no risk".

Example from a live scan on 28 Oct 2026: log4j-core 2.14.1's Log4Shell CVEs are in KEV and score 100; lodash 4.17.15's CVE-2021-23337 (HIGH, EPSS 0.213) scores 16.0; jinja2 2.10's sandbox escape (MEDIUM, EPSS 0.00892) scores 0.446.

The first idea was `EPSS × weight × (2 if in KEV)`. On real numbers that left a KEV entry with EPSS 0.01 below an unexploited bug with EPSS 0.2, which is backwards: KEV is evidence of exploitation, EPSS is only a forecast.

## Decisions

| # | Decision | Why |
|---|----------|-----|
| 1 | Serverless (Lambda + API Gateway + DynamoDB), not ECS + RDS | Almost free when idle, which matters for a portfolio project that's mostly not in use. The trade-off is cold starts |
| 2 | Scans run async through SQS | Big SBOMs need hundreds of OSV/EPSS calls. That shouldn't hold an HTTP request open, and SQS retries failed jobs |
| 3 | LLM output is a *draft* that a person must accept | The model can invent threats or miss real ones. Nothing it says counts until a human accepts it |
| 4 | Single-table DynamoDB with the user id in the partition key | Per-user isolation comes from the key design, not only from app code |
| 5 | GitHub Actions to AWS with OIDC | No long-lived AWS keys stored anywhere |
| 6 | Ingest keeps only exact versions; everything else goes in a `skipped` list with a reason (Day 4) | OSV answers "is version X affected", so `numpy>=1.24` can't be checked. Showing what wasn't checked is more honest than a clean-looking report that silently missed half the file |
| 7 | Upload limits: 5 MB, 20,000 dependencies, nested CycloneDX walked without recursion | Uploaded files are attacker-controlled input (the Tampering and DoS rows below) |
| 8 | OSV lookups: batch of 1000, cache ids 6 h and details 24 h, retry 429/5xx with capped backoff, no redirects; failures mark a dependency "not checked" (Day 5) | A scan that can't reach OSV must not look clean. Cached answers keep repeat scans fast and polite to a free service |
| 9 | One finding per real bug: records that share an id or alias are merged, keeping the one with a severity | OSV returns jinja2 2.10's 6 bugs as 12 ids (each as GHSA and PYSEC), which would double-count risk |
| 10 | KEV membership sets likelihood to 1.0 instead of doubling EPSS (Day 6) | See "Risk score" above |
| 11 | EPSS: ≤100 CVEs and ≤2000 chars per request, cached 24 h including "EPSS has no score"; values must be finite and in 0–1; a failed chunk leaves its findings unscored and the scan incomplete | The API pages at 100 and documents the 2000-char limit. EPSS publishes once a day |
| 12 | KEV: download the whole feed daily, reject it if `count` doesn't match or it has under 1000 entries, keep using the last good copy for up to 3 days (marked stale) | A truncated feed would make exploited CVEs look unexploited. One 1.8 MB file a day is cheaper than a call per CVE |
| 13 | Web is a Next.js static export (`output: "export"`); the browser calls the API with the user's token (Day 7) | Matches CloudFront + S3 hosting: no server to run or patch. Costs: no `headers()`, `proxy.ts`, redirects or Server Actions, and data loads client-side |
| 14 | CSP comes from a CloudFront response-headers policy, using SHA-256 hashes of the export's inline scripts instead of `'unsafe-inline'` (built on Day 15, decision 51) | Nonces need a server per request, and Next's docs say nonces don't work with partial prerendering anyway. A static export's 3 inline scripts are fixed at build time, so they can be hashed |
| 15 | No API URL configured → the web app shows labelled sample data; API responses are zod-validated, fetched with no cookies, no redirects, a 10 s timeout and a 2 MB cap | Lets the UI be built before the projects API exists (Day 13) without ever passing sample data off as real |
| 16 | Findings page is `/findings?project=<id>`; the id must be a UUID before it goes into the API path, and a 404 reads "doesn't exist, or you don't have access" (Day 8) | A static export can't pre-render a page per project. One message for missing and forbidden means ids can't be probed |
| 17 | In the findings table, missing risk and EPSS sort last in both directions | Sorting ascending would otherwise put "no data" at the top, where it reads as "safest" |
| 18 | Resolved on Day 15 (decision 52). Was: Next 16 prefetches `findings/__next.findings.__PAGE__.txt` (and the same for `threat-model/`), but the export writes `findings/__next.findings/__PAGE__.txt`. Needs a CloudFront rewrite (Day 15/16) | Until then only the prefetch 404s; the link still works as a normal page load |
| 19 | LLM drafting goes through a small `Drafter` interface; the one adapter is Claude (`claude-opus-5-5`), and it's **off unless `THREATLENS_LLM_PROVIDER=anthropic`** and a key is set (Day 10) | No key, no outbound call, no cost until it's switched on on purpose. Tests use a fake drafter and the real SDK against a mocked HTTP layer, so the suite never needs a key |
| 20 | Structured JSON output from the API, then validated again with our own Pydantic models: bad items dropped, duplicates dropped, at most 25 threats, and zero usable threats is an error | The API schema can't express our length limits. Failing closed means a broken answer never shows up as an empty "no threats" model |
| 21 | Re-drafting replaces only untouched LLM drafts. Anything accepted, rejected, edited or written by hand stays | A second draft must never throw away a person's review work |
| 22 | At most 20 drafts per rolling hour across the API (`THREATLENS_LLM_DRAFTS_PER_HOUR`), counted before the call | Each draft is a paid call. A failed call can still be billed, so it still counts |
| 23 | Server-side refusal fallback (`fallbacks: "default"`) is on | Threat modelling describes attacks, so a safety classifier can decline. The API then retries on its fallback model; if that also declines, the user gets "write the threats by hand" |
| 24 | Threat-model page applies a change only after the API confirms it; ids go into a path only after a UUID check; error codes are read from an allow-list and the server's message is dropped (Day 11) | A reviewed threat model is a record. The screen must never show an accept the server didn't save |
| 25 | Markdown export holds accepted threats only and escapes all threat text | The text came from a user or an LLM that read user input. Unescaped, it could add links or images (tracking pixels) when the file is rendered on GitHub |
| 26 | The API checks every access token itself: RS256 only (checked before any key lookup), issuer, expiry with 30 s leeway, `token_use=access` and our `client_id`; the user id is the token's `sub` (Day 12) | API Gateway's JWT authorizer will check too, but the API must not depend on it: the local dev path has no gateway. Pinning RS256 stops `alg: none` and HS256-with-the-public-key forgeries. ID tokens and tokens for another app client of the same pool are refused |
| 27 | Local dev uses a stand-in issuer inside the API (`POST /dev/token`, key made at startup and never stored). The settings refuse it in prod | Dev and prod run the same token checks, with no Cognito pool needed until Day 16 and no shared dev key to leak |
| 28 | A threat model belongs to one user. Someone else's model gets the same 404 as a missing one. Caps per user (50 models, 5 drafts an hour) as well as overall | No id probing. One account can't fill the store or spend everyone's drafts |
| 29 | Web sign-in: Cognito hosted UI with authorization code + PKCE (no client secret), one-time `state` checked and deleted on return, code removed from the address bar. Only the access token is kept, in `sessionStorage`; ID and refresh tokens are dropped. `?next=` must be a same-site path | A static site can't keep an httpOnly cookie, so the token is readable by script and the strict CSP (decision 14) is the XSS defence. Tab-only storage and no refresh token cap a stolen token at its one-hour life. A checked `next` stops open redirects |
| 30 | Sign-in is skipped when no API is configured | The app then shows only labelled sample data, and there's nothing to protect |
| 31 | Tokens are checked in the threadpool, Cognito's keys are fetched at startup, and after a failed key fetch the API answers 503 (with `Retry-After`) for 30 s without trying again. Keys already cached keep working | The key fetch is a blocking call with a 5 s timeout. On the event loop it would stall every request, `/health` included, and during an outage each sign-in check would hold a worker for the full timeout |
| 32 | Threats live inside their threat model's item, not as items of their own | Every change touches the whole model anyway (re-drafting swaps a set of threats at once), and one item makes every change atomic. 100 threats of maximum length in 4-byte characters would pass DynamoDB's 400 KB limit, so a save over 350 KB is refused with `409 too_large`, never truncated |
| 33 | Optimistic locking: every save says which version it read, and fails if another save came first. The store then re-reads, applies the change again (re-checking duplicates and caps) and tries up to 3 times, then answers `409 edit_conflict` | Lambda runs many copies of the API at once. Without a version check, two edits at the same moment would silently drop one |
| 34 | Per-user caps are enforced in a transaction with the write (a counter item with a condition), not by counting first | Count-then-write lets two creates at the same moment both pass the check |
| 35 | The draft guard is a lease on the model item (conditional update, 6 minutes, released only by its own holder), replacing the per-process set from Day 10 | It holds across API instances, and if a process dies mid-draft the lease runs out instead of locking the model forever |
| 36 | The in-memory store keeps a global cap (500 items) and is refused in prod. DynamoDB has no global cap; per-user caps plus admin-created accounts (Day 16) bound the total | Answers the #18 review: with a global cap of 500 and 50 per user, ten throwaway accounts would block everyone else. A global counter item would also be a single hot key |
| 37 | Store calls are blocking (boto3), so routes that touch the store are plain `def` (threadpool) and the async draft route sends its store calls to the threadpool | Same reason as decision 31: a blocking call on the event loop stalls every request |
| 38 | DynamoDB throttling and outages are `503 storage_busy` / `storage_unavailable` with `Retry-After`. A stored item that fails validation is a 500 and is logged by key only, never served half-read. Other DynamoDB errors (missing table, no permission) are not dressed up as a 503 | Busy is the client's to retry. A broken item or wrong IAM policy is ours to fix, and should be loud |
| 39 | A per-user budget of 20,000 DynamoDB write units an hour (1 per KB of item written, failed conditional writes included) across threat models and projects. Over it: `429 write_limit` with `Retry-After` | Every threat edit rewrites the whole model, up to ~340 units. A script editing a big model in a loop would cost a few hundred dollars a day with no LLM call involved; a request count alone wouldn't bound that. The budget caps one account at about $0.60 a day per API copy. It's per process, so API Gateway throttling (Day 16) is the shared limit. An update is charged at the larger of the old and new size, as DynamoDB bills it, and a draft is checked against the budget before the paid LLM call |
| 40 | Findings are one JSON file per scan in S3, not DynamoDB items (changes the Day 1 plan) | Written once and read whole, and up to 20,000 per scan. As items, a big scan would cost thousands of write units; as one S3 object it's one PUT. Scan status stays in DynamoDB, where the versioned saves are |
| 41 | The API parses the upload before queueing; the worker does the network part (OSV, EPSS, KEV) | A bad file is refused at once with `422 bad_file`, not minutes later. On a real 4-line file the upload answered in 0.22 s and the scan took 22 s |
| 42 | Queue messages carry ids only (`owner`, `project_id`, `scan_id`); the worker reads everything else back by key | A message can't carry data of its own, and one naming another user's scan finds nothing, because the owner is the key |
| 43 | The worker assumes at-least-once delivery: done/failed scans are skipped, the queued-to-running claim is a versioned save only one worker wins, a scan "running" for over 15 minutes is taken over, and 3 attempts then `failed` with a fixed message | SQS can deliver twice, and a Lambda can die mid-scan. The visibility timeout (Day 16) must be at least 15 minutes, or a live scan gets a twin. Each attempt writes its own findings file and the record names the winner's, so a slow run that lost its scan can't replace the result. Crash details stay in the logs |
| 44 | The worker Lambda reports failures per message (`batchItemFailures`) | One bad scan doesn't make the whole batch run again |
| 45 | Without an SQS queue (local work) scans run in a thread inside the API; prod requires a queue URL and a bucket | No AWS needed to work on it, and prod can't fall back to the thread by accident |
| 46 | 10 scans per user per hour, 200 for the whole API | OSV, EPSS and KEV are free public services; one account mustn't hammer them through us |
| 47 | Uploads go through the API for now, capped at 1 MB and counted while reading (a chunked body has no Content-Length) | Simple until Terraform (Day 15–16). Then presigned S3 uploads, which also lift the size limit |
| 48 | CloudFront serves the site and `/api/*` (to API Gateway, prefix stripped by a function) on one origin (Day 15) | No CORS anywhere, `connect-src 'self'`, and the web build doesn't depend on any AWS address, which also breaks the loop of build → CSP hashes → apply → API URL → build |
| 49 | The API's CloudFront behaviour uses a cache policy with `Authorization` in the key and `max_ttl` 1 | CloudFront only forwards `Authorization` if it's part of the cache key; the API sends `Cache-Control: no-store`, so nothing is cached in practice |
| 50 | No CloudFront custom error page; CloudFront may list the bucket | Error pages apply to every behaviour and would replace the API's JSON 404/403 with HTML. With list access a missing file is a plain 404, not S3's 403 |
| 51 | CSP hashes are computed from the actual export (`infra/scripts/csp-hashes.mjs`) and passed to Terraform as a variable | Resolves decision 14. The export has 8 distinct inline scripts, a 647-character policy, under CloudFront's 1,783 limit. Checked in Chromium under the real policy with 0 violations |
| 52 | Clean URLs → `.html` in the pages function. Until Next 16.4.5 it also rewrote prefetches (`/a/b/__next.a.b.__PAGE__.txt` → `/a/b/__next.a/b/__PAGE__.txt`, decision 18); 16.4.5 writes them under the requested names, so that rewrite was removed (25 Nov) | The e2e job runs the function's tests against its own fresh export, so the next layout change fails CI instead of breaking prefetch in production, which is how this one was caught |
| 53 | API Lambda: Mangum on Python 3.12 x86_64, zip built from the lockfile with Linux wheels (60 MB unzipped, budget 150), smoke-tested in AWS's Lambda image in CI; 29 s timeout, X-Ray on, IAM limited to its own log group | x86_64 so CI can run the real runtime image without emulation. A wrong-platform wheel fails in CI, not after a deploy |
| 54 | API Gateway checks the Cognito JWT first (except `GET /health`), stage throttling 20 rps / burst 40, access logs without headers, query strings or bodies | Bad tokens never cost a Lambda call, and the throttle is the one limit shared across every Lambda copy (decision 39). The app still checks tokens itself |
| 55 | Budget alarm (50% and 100% actual, 100% forecast) is in the first Terraform, ahead of the plan's Day 17 | It must exist before anything is ever applied |
| 56 | One IAM role per Lambda, each listing single resources: the API may put `uploads/` and get `findings/`, the worker the other way round; no one gets Scan, DeleteItem or table admin; KMS only via DynamoDB, S3, SQS (and Secrets Manager for the API) (Day 16) | A compromised function can only do its own job. The worker can't read the LLM key or send scans; the API can't read uploads back |
| 57 | The queue policy denies `SendMessage` to every principal but the API's role | The worker trusts a message's ids (decision 42), so who may send is part of the trust boundary (review of #26) |
| 58 | One customer-managed KMS key (rotated yearly) for the table, uploads bucket (with a bucket key), queues, secret, Lambda environment and log groups; the uploads bucket refuses writes with any other key | One key policy to reason about. CloudWatch Logs gets the key only for this account's log groups |
| 59 | Cognito: admin-created accounts only, 12-character passwords, optional TOTP MFA, code + PKCE web client with no secret and no direct password flows, 60-minute tokens, revocation on, no user-existence hints | Closes the #18 review's throwaway-account point. The web app keeps only the access token, so the refresh token is as short as Cognito allows |
| 60 | The LLM key lives in Secrets Manager, written by hand, read by the API on the first draft and kept; prod refuses the key in an environment variable | Never in the repo, Terraform state or the Lambda console. Reading it lazily means a Secrets Manager outage only breaks drafting |
| 61 | Worker: 600 s timeout (under the 15-minute SCAN_TIMEOUT), batch size 1 with per-message failures, at most 2 running at once; queue visibility 6x the timeout, dead-letter queue after 5 receives (kept 14 days); uploads expire after 7 days | Polite to OSV, EPSS and KEV, a live scan is never taken over, and crashes the worker never saw end up somewhere to look at. Old dependency lists don't sit around |
| 62 | The API Gateway resource lives in the root module, and a deploy applies twice (infra, then the CSP after the web build) | Breaks two loops: web needs the API's domain, auth needs the web URL, the API needs auth's client id; and the build needs auth's outputs while the CSP needs the build |
| 63 | Semgrep and Trivy (lockfiles) fail CI on findings. Trivy fails only on MEDIUM or worse with a fixed version; dev tools are scanned too. A Semgrep finding is fixed, or silenced on its own line with `# nosemgrep: <rule-id> - <reason>`; never a blanket ignore file or a dropped ruleset | A finding with no fix can't be acted on, so it would only teach people to ignore red builds. Dev tools run in CI and on laptops, so they're attack surface too |
| 64 | CI writes a CycloneDX SBOM of what ships (no dev tools) and runs ThreatLens's own parser on it | The SBOM is the evidence for "what's in it". Parsing it ourselves catches a change in Trivy's output, or a parser bug, before a user's upload does |
| 65 | Every GitHub Action pinned to a commit, and every Docker image CI pulls from Docker Hub (Trivy, Semgrep, DynamoDB Local) pinned to a digest; Dependabot proposes updates weekly once a release is 7 days old; security updates go straight through | A tag can be moved to malicious code after review (as in the tj-actions incident), a commit or digest can't. The scanners see the whole checkout, so they get the same rule. AWS's Lambda image is still pulled by tag: it only runs our own zip in a smoke test Hijacked releases are usually pulled within days |
| 66 | The shadcn CLI is not a dependency; its one CSS file is copied in with its licence | It was only needed for that file, and it brought about 100 packages, including an unfixable deepmerge advisory (GHSA-gcqx-w48m-w2h4), into the app's tree |
| 67 | GitHub repo scans: the worker pins the default branch to a commit, reads the lockfiles there, and stores them merged as one CycloneDX snapshot under `snapshots/` (worker may put and get there only; expires after 7 days). The commit is saved after the snapshot, and a scan without one fetches again | The API answers at once (API Gateway stops at 30 s). A retry scans the same commit without fetching again, and the snapshot reuses the parser and findings code unchanged. A separate prefix means the worker can't change users' uploads, and keying on the saved commit means a worker that dies between storing and saving can't leave a scan with no commit or counts |
| 68 | A repo is accepted only as `owner/name` or `https://github.com/owner/name`; every URL is built from fixed hosts (api.github.com, raw.githubusercontent.com) and redirects aren't followed | The user names a repo, never a URL, so the worker can't be pointed at internal addresses (SSRF). A renamed repo answers with a redirect, which becomes a clear "use its current name" |
| 69 | Two API calls per scan (commit, file tree), files by raw URL; no GitHub token yet. At most 20 files, 1 MB each, 5 MB in all; vendored folders skipped. Rate limits (primary and secondary), not found, moved and empty fail at once with their own message; GitHub outages are retried, within 240 s for the whole fetch. A file bigger than the tree said is skipped like any other bad file | Without a token GitHub allows 60 API calls an hour per IP, so at most 30 repo scans an hour per IP; Lambda's outbound IPs are shared with other AWS customers, so in practice it can be fewer. A token in Secrets Manager is the fix if that's hit. The caps keep a monorepo from becoming a big download |
| 70 | Snapshots keep each package's direct/transitive flag in a `threatlens:direct` component property, and the CycloneDX parser keeps file order | Findings say whether a package is yours to bump or comes through another one; file order makes results match what the user sees in their file |
| 71 | Read `uv.lock`, `poetry.lock` (stdlib `tomllib`) and `pnpm-lock.yaml` v6/v9 (PyYAML's safe loader, pure-Python version, with YAML aliases refused); git, path, URL and `file:`/`link:` entries are reported as skipped | Many projects, ThreatLens included, commit only these. The C (libyaml) loader is 5x faster, but deep nesting (200 KB of `[`, or 3,000 indent levels) overflows its C stack and kills the process, which would let one upload take the API down; the Python loader raises an error we catch. pnpm never writes aliases, and allowing them lets `<<` merge keys copy pairs exponentially (a 582-byte file took 107 s) |
| 72 | pnpm override: typescript-eslint's minimatch pinned to 11.0.4 (GHSA-g3hv-75wg-m249, fixed in 11.0.1; 10.x has no fix) | Found by ThreatLens scanning its own lockfile. typescript-eslint itself moves to minimatch 11 in 8.72.3, so far only in alphas; 11.0.4 is the newest release over a week old. Remove the override once a stable typescript-eslint has it. ESLint checked still reporting TypeScript errors with it |
| 73 | Logs are one JSON object per line (`THREATLENS_LOG_FORMAT=json`, required in prod): one line per request (method, route template, status, duration, request id, a 16-character hash of the caller's id) and per scan outcome (counts, seconds, attempt). The request id is always the server's own; a client's `X-Request-ID` is only logged beside it, and only if it is 8-64 ASCII letters, digits or dashes. Scan messages carry the upload's request id, so the worker's lines have it too. Only ids, counts, class names and fixed messages are logged, values cut to 300 characters; tracebacks keep frames and exception classes but not messages; httpx's per-call lines are off | CloudWatch Logs Insights and metric filters can query fields, which the alarms and dashboard (day 19, part 2) build on. The request id is the one in the response header and error body, so a user's report leads straight to the API line and to the scan it started. Two clients can't share an id. The caller hash says which account made a call without writing the id itself (local ids contain the username). Exception messages can quote user input (pydantic's `input_value`), so they stay out. Route templates group requests without ids. JSON escaping stops a value from forging a line |
| 74 | Alarms (8) and one dashboard in a `monitoring` module, emailed through an SNS topic encrypted with the data key. AWS's own metrics where they exist (API 5xx and p95 latency, Lambda errors per function, dead-letter queue not empty, oldest scan message over 3 hours); log metrics only for what AWS can't see (unhandled API errors, failing scan attempts). A failed *scan* isn't alarmed, a failed *attempt* is | Every alarm is something to act on: a final scan failure is usually the user's (bad file, missing repo), while a failed attempt means OSV, EPSS, GitHub or storage trouble. Built-in metrics are free and can't drift from the code; 8 alarms, 4 log metrics and 1 dashboard stay inside CloudWatch's free tier. Missing data counts as fine, since no traffic is normal for a portfolio app |
| 75 | One Playwright end-to-end journey against the built static site, served by a small Node server that runs the real CloudFront function files and passes `/api` to the real API in local mode (memory storage, no AI key). Any console error or unexpected 4xx/5xx fails it | Unit tests mock `fetch` on one side and use TestClient on the other; this checks that the two actually agree, through the same single-origin routing as production. Using the CloudFront functions themselves means a rewrite bug shows up here, not after a deploy. Local mode and no AI key keep it free, offline from AWS and deterministic |
| 76 | The findings page uploads a file and follows its scan by polling `GET /scans/{id}` (2 s, then 5 s after a minute; stops after 15 minutes, 5 failed checks in a row, a 401 or a 404). Refusals get fixed messages per error code; a failed scan shows the worker's `error`, which the worker writes for users (fixed strings and parser reasons, at most 200 characters) | Polling needs no WebSocket or extra AWS service, and a scan takes seconds to a minute. Stopping on its own keeps a forgotten tab from polling all day. The web app still never shows the text of an HTTP error body, only fixed messages per code (`lib/api-error.ts`); the scan's `error` field is part of the scan record and shown as plain text |
| 77 | pnpm 10, pinned by hash, with `minimumReleaseAge` (7 days), `blockExoticSubdeps` and `trustPolicy: no-downgrade`; dependencies' install scripts stay blocked | The same week's wait as Dependabot, applied to every install, not just its PRs. Packages deeper in the tree can't come from git or a URL. A release published without the provenance its earlier ones had is refused, which is how most hijacked npm releases look. The native packages (sharp, Tailwind's oxide, lightningcss) ship prebuilt binaries, so their scripts aren't needed |
| 78 | Access logs for CloudFront and for the web and uploads buckets go to one log bucket in a `logs` module: public access blocked, HTTPS only, SSE-S3, versioned, deleted after 90 days. S3 server access logs are allowed by bucket policy to `logging.s3.amazonaws.com` from this account's `threatlens-*` buckets only. CloudFront's standard logs still need a bucket ACL, so this bucket alone has ACLs on, with the grant to CloudFront's log delivery account written out | Who fetched what and when, including requests that never reached the API (static files, refusals at the edge). The ACL grant is in Terraform because CloudFront adds it by itself when logging is turned on, and Terraform would remove it on the next apply. SSE-S3, not KMS: S3 server access logging can't write to a bucket with a customer KMS key. No cookies in the CloudFront logs: they'd carry the session. Cost is S3 storage only, under a cent a month at the levels in WELL-ARCHITECTED.md |
| 79 | X-Ray traces the worker only; the API function's tracing is PassThrough. Cognito's `user_pool_tier` is set to Essentials | Lambda samples the first request each second plus 5% and ignores X-Ray sampling rules, so the planned sampling rule wouldn't have changed anything, and at low steady traffic nearly every API request would be traced (about $3 a month at a million requests). HTTP APIs send no trace header, so PassThrough records nothing; the API's alarms are on metrics and its request log lines carry the duration. The worker runs once per scan, the slow path worth seeing. Essentials is today's default, written down so it can't change; Lite may be cheaper past 10,000 users but needs its features checked first |
| 80 | One deadline for a whole draft (`THREATLENS_LLM_DRAFT_SECONDS`, 90 s locally, 22 s in AWS), covering the key read, the call and the SDK's retries; past it `504 llm_timeout` | The API Lambda stops at 29 s. Without its own deadline a long draft died as API Gateway's generic error, logged nothing and held the lease for 6 minutes. A stopgap: long drafts still fail, now cleanly. Moving drafts to a queued worker like scans is issue #51 |
| 81 | Cognito on the Lite plan, with the domain pinned to the classic hosted UI (`managed_login_version = 1`) | Lite has everything ThreatLens uses: the classic hosted UI, optional TOTP, OAuth code + PKCE, and the pool settings from decision 59, all of which predate the November 2024 plans. Both plans are free up to 10,000 monthly users; past that Lite is $0.0055 a user against Essentials' $0.015. Managed login needs Essentials, so the UI version is set rather than left to an undocumented default. Moving back is a one-line change if passkeys, email MFA or refresh-token rotation are ever wanted (#70) |

## Threat model of ThreatLens (STRIDE)

Trust boundaries: browser ↔ API Gateway, API ↔ outside APIs (OSV, EPSS, KEV, LLM), worker ↔ uploaded files.

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **Spoofing** | Someone calls the API as another user | Cognito access tokens checked at API Gateway and again in the API (decision 26), with tests for expired, wrong-issuer, wrong-client, ID-token, `alg: none`, HS256 and tampered tokens. The user id comes from the token, never from the request body |
| **Spoofing** | The sign-in callback is used to log a victim into the attacker's account (login CSRF), or `?next=` sends them to a look-alike site | One-time `state` per tab, checked before the code is exchanged, and PKCE. `next` accepts same-site paths only (decision 29) |
| **Tampering** | A crafted SBOM/lockfile exploits the parser (huge file, deep nesting, zip bomb) | Size limit on the presigned upload, strict parsers with depth limits, the worker has no network access except the allow-listed APIs |
| **Tampering** | Prompt injection in the architecture text changes the LLM's output | The text is wrapped in `<architecture>` tags (a closing tag inside it is defanged) and the system prompt says it's data, not instructions. The output must match a fixed schema and is validated again on our side. It's shown as a draft only and never executed or used to call tools. Injection can still bend *what* the draft says, which is why a person accepts each threat |
| **Tampering** | Two edits at the same moment, from two tabs or two Lambda copies, silently overwrite each other | Version check on every save, re-applied on a clash (decision 33). Tested with forced clashes and with parallel threads against DynamoDB Local in CI |
| **Repudiation** | A user denies accepting or rejecting a threat | Every accept/reject is stored with the user id and a timestamp. Every API call is logged to CloudWatch as JSON with a server-chosen request id, a hash of the caller's id, the route, status and time (decision 73), next to API Gateway's access log. Logs aren't tamper-proof against someone with AWS access; CloudTrail covers that |
| **Information disclosure** | One user reads another's projects (IDOR) | The partition key is the user's `sub` from a verified token, so a request can't name another user's item; a `sub` can't contain `#`, so keys can't be forged. Tests check cross-user reads, leases and lists against both stores |
| **Information disclosure** | The LLM API key leaks | Kept in Secrets Manager under our KMS key and put in by hand, so never in the repo or Terraform state; read by the API role only, on first use; prod refuses it as an environment variable (decision 60). Gitleaks in CI and push protection on the repo |
| **Information disclosure** | Uploaded SBOMs (a customer's dependency list) are read by someone else or kept forever | Private bucket, block public access, https only, KMS with our key only, read only by the worker's role; uploads expire after 7 days, including ones whose scan record never got written (decisions 56, 58, 61) |
| **Denial of service** | Huge scans or many scans run up the AWS bill | API Gateway throttling, per-user scan limit, SQS batch size limit, AWS budget alarm |
| **Denial of service** | Repeated drafting runs up the LLM bill | Drafting off by default, 20 drafts per hour cap, architecture text capped at 8,000 characters, `max_tokens` set, provider spend limit on the key |
| **Denial of service** | Cognito's key endpoint is slow or down, and every request waits on it | Key fetch off the event loop, warmed at startup, and a 30 s fail-fast window after a failure (decision 31). Signed-in users with a cached key aren't affected |
| **Denial of service** | A signed-in script edits a large threat model in a loop, and each edit rewrites up to 350 KB (cost, not outage) | Per-user write-unit budget (decision 39), API Gateway throttling on Day 16, AWS budget alarm. Longer term, threats as their own items would make an edit ~1 KB |
| **Tampering** | A forged or replayed queue message runs or changes someone's scan | Only the API can send to the queue (IAM, Day 16). Messages are ids only and are checked against a strict schema; the worker reloads the scan by its owner key, and repeats of a finished scan do nothing (decisions 42, 43) |
| **Denial of service** | One account starts scans in a loop and has us hammer OSV/EPSS | 10 scans per user per hour, 200 overall, 1 MB uploads, 20,000 dependencies per file (decision 46) |
| **Denial of service** | OSV/EPSS rate-limit or go down | Cache responses in DynamoDB with a TTL, back off and retry, and mark the scan "partial" instead of failing |
| **Spoofing** | Someone calls the API at its execute-api URL, around CloudFront | The JWT authorizer and the app's own token check apply there too; only the CloudFront response headers are missing, and those only matter for pages, not JSON |
| **Elevation of privilege** | A compromised Lambda reaches other AWS resources | One IAM role per function naming single resources (decision 56): the worker can't read the secret or send scans, the API can't read uploads back or consume the queue; the queue refuses senders other than the API (decision 57) |
| **Tampering** | A hijacked dependency or GitHub Action runs code in CI or ships in the app | Lockfiles with hashes, Actions pinned to commits, a 7-day wait before version updates, Trivy on both lockfiles, an SBOM per build, and CI holds no AWS or deploy credentials (decisions 63-66) |
| **Tampering** | A repo scan is used to make the worker fetch an internal or attacker-chosen URL (SSRF), or a huge repo to tie it up | Only a repo name is accepted and checked against a strict pattern before anything is queued; hosts are fixed and redirects not followed; file count, size and tree size are capped, and sizes are counted while reading (decisions 68, 69) |
