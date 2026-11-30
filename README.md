# ThreatLens

[![CI](https://github.com/AnoushahWasif/threatlens/actions/workflows/ci.yml/badge.svg)](https://github.com/AnoushahWasif/threatlens/actions/workflows/ci.yml)

An application security workspace that helps a small team decide what to fix first.

![Signing in, scanning a requirements.txt, opening the riskiest finding and writing a threat model](docs/demo.gif)

*Recorded from the real app in local mode (`apps/web/e2e/demo.spec.ts`), with live OSV, EPSS and KEV data. AI drafting was off, so the two threats were added by hand.*

Give it a project (an SBOM or lockfile, plus a short description of the architecture) and it will:

1. **Find vulnerable dependencies** using the [OSV.dev](https://osv.dev) database.
2. **Rank them by real risk**: how likely each CVE is to be exploited in the next 30 days ([FIRST EPSS](https://www.first.org/epss/)) and whether it's already being exploited ([CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)), not just its CVSS score.
3. **Draft a STRIDE threat model** from the architecture description using an LLM, which you then review, edit, accept or reject.
4. **Show it on a dashboard**: findings by severity, the riskiest packages, and a table you can sort, filter and open.

**Status:** everything runs locally and is tested. The AWS side is written in Terraform and checked in CI, but it has never been applied, so there's no live demo yet.

## Why

Most scanners return hundreds of CVEs sorted by CVSS, and most of those will never be exploited. EPSS and KEV are public, free signals that make the list much shorter. Threat modelling is the other half: it's the step teams skip because it takes a blank page and an expert. An LLM draft that a human reviews makes the blank page go away without trusting the model blindly.

## Results

From the demo above: 7 pinned packages in a `requirements.txt` gave **145 findings** (16 critical, 71 high). The top of the list isn't a critical. It's a *high* in pillow 8.1.0 (the libwebp heap overflow, GHSA-j7hp-h8jx-5ppr), because it's in CISA KEV and EPSS puts it at 52.8%. The best-scored critical (django 3.2.0) comes second at 44. Sorting by CVSS would have put 16 criticals above it.

Other real runs:
- a 4-line `requirements.txt`: upload answered in 0.22 s, scan done 22 s later with 24 findings;
- `pallets/flask` by repo name: 21 dependencies, 14 findings in 28 s;
- ThreatLens's own lockfiles: `uv.lock` 55 packages, 0 findings in 3.1 s; `pnpm-lock.yaml` 729 packages, 2 findings in 3.6 s (both since fixed).

Tests: 711 API tests (run twice in CI, the second time against DynamoDB Local), 160 web unit tests, a Playwright journey through the built site, and the CloudFront function tests.

## Stack

- **Web:** Next.js (static export), TypeScript, Tailwind, shadcn/ui, Recharts, Vitest, Playwright
- **API and worker:** Python 3.12, FastAPI, Pydantic v2, uv, pytest; Claude for threat-model drafts
- **AWS (Terraform, not applied):** S3 + CloudFront, API Gateway + Lambda, SQS, DynamoDB, Cognito, Secrets Manager, KMS, CloudWatch; deployed from GitHub Actions with OIDC, no stored AWS keys
- **Security pipeline:** Gitleaks, Semgrep, Trivy, a CycloneDX SBOM of ThreatLens itself, Dependabot, every Action pinned to a commit

## Architecture

```mermaid
flowchart TB
    WEB[Next.js app in the browser] --> CF[CloudFront + S3]
    WEB -->|sign in| COG[Cognito]
    WEB -->|JWT| APIGW[API Gateway] --> API[API Lambda, FastAPI]
    API --> DB[(DynamoDB)]
    API -->|upload| S3U[(S3 uploads and findings)]
    API -->|enqueue scan| Q[SQS] --> W[Worker Lambda]
    W -->|package + version| OSV[OSV.dev]
    W -->|CVE ids| EPSS[EPSS]
    W -->|catalogue| KEV[CISA KEV]
    W --> S3U
    API -->|architecture text| LLM[LLM API]
```

Only package names and versions leave for OSV, CVE ids for EPSS, and the architecture text the user wrote for the LLM. Details, decisions and a STRIDE threat model of ThreatLens itself are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). [docs/WELL-ARCHITECTED.md](docs/WELL-ARCHITECTED.md) reviews it against the six Well-Architected pillars, with a monthly cost estimate (about $1.40 idle). [docs/RUNBOOK.md](docs/RUNBOOK.md) says what to do when each alarm fires.

## Quick start

Needs Python 3.12 with [uv](https://docs.astral.sh/uv/), and Node 22.12+ with corepack.

```bash
# API on http://localhost:8000: local sign-in, in-memory store, no AI key
cd apps/api && uv sync && uv run uvicorn threatlens_api.main:app --port 8000

# web on http://localhost:3000, in a second terminal
corepack enable && pnpm install
cd apps/web && NEXT_PUBLIC_API_URL=http://localhost:8000 pnpm dev
```

Sign in with any username. Without `NEXT_PUBLIC_API_URL` the web app shows labelled sample data instead. `make lint` and `make test` run the API checks. [apps/web/README.md](apps/web/README.md) covers the web tests and the end-to-end run.

## Repo layout

```
apps/api/     FastAPI service and scan worker (Python, uv)
apps/web/     Next.js frontend (pnpm)
infra/        Terraform for AWS, and the CloudFront functions
docs/         architecture, Well-Architected review, runbook, secure-SDLC notes
scripts/      demo GIF builder
```

## Scans

```bash
curl -X POST "$API/projects/$PROJECT/scans?filename=requirements.txt" \
  -H "Authorization: Bearer $TOKEN" --data-binary @requirements.txt
# 202, scan "queued"; poll GET /projects/$PROJECT/scans/$SCAN, then GET /projects/$PROJECT/findings
```

The API reads the file straight away (CycloneDX JSON, `requirements.txt`, `package-lock.json`, `pnpm-lock.yaml` v6/v9, `uv.lock` or `poetry.lock`, up to 1 MB) and refuses a bad one with a 422. The network part (OSV, EPSS and KEV) runs in a worker from a queue: a thread inside the API locally, a Lambda fed by SQS in AWS. A partial scan (OSV or EPSS couldn't answer for some packages) says so in its counts instead of looking clean. Risk is 100 × likelihood (KEV, else EPSS) × a severity weight, and findings with no EPSS or KEV data come last, because missing data isn't the same as low risk.

Direct and transitive packages are told apart for `uv.lock`, `pnpm-lock.yaml` and `package-lock.json`; `poetry.lock` doesn't record it, so everything there counts as direct. Packages from a private index are checked as PyPI packages: if an internal package shares a public name, it gets the public package's advisories, which is also the name an attacker would use for dependency confusion.

A public GitHub repo can be scanned by name:

```bash
curl -X POST "$API/projects/$PROJECT/scans/github" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"repo": "https://github.com/pallets/flask"}'
```

The worker pins the default branch to a commit, reads up to 20 `requirements*.txt`, `package-lock.json` and CycloneDX files from it, and scans them together; the scan record shows the commit.

## Threat models

| Route | What it does |
|-------|--------------|
| `POST /threat-models` | Save a name and an architecture description (40–8,000 characters) |
| `POST /threat-models/{id}/draft` | Ask the LLM for STRIDE threats; they're stored with status `draft` |
| `GET /threat-models/{id}` | Read the model and its threats |
| `POST /threat-models/{id}/threats` | Add a threat by hand (stored as `accepted`) |
| `PATCH` / `DELETE /threat-models/{id}/threats/{threat_id}` | Edit, accept, reject or remove a threat |

Drafting is **off by default**, and the route answers `503 llm_disabled`. To turn it on, set `THREATLENS_LLM_PROVIDER=anthropic` and `THREATLENS_LLM_API_KEY` in `apps/api/.env`. Each draft is a paid API call, so the API allows 20 an hour in total and 5 an hour per user. Re-drafting replaces only drafts nobody has touched. The export holds accepted threats only.

## Sign-in and storage

Every project, scan and threat-model route needs a bearer token, and each user sees only their own data: anyone else's reads as "not found". In production the tokens come from Amazon Cognito (hosted sign-in page, authorization code + PKCE, admin-created accounts only). Locally the API runs a stand-in issuer that accepts any username, and it refuses that mode when `THREATLENS_ENVIRONMENT=prod`. Limits per user: 50 threat models, 10 scans an hour.

Everything goes in one DynamoDB table keyed by user ([layout](docs/ARCHITECTURE.md#dynamodb-layout-day-13)), with an in-memory store of the same rules for local work. Every save checks the version it read, so two edits at once can't overwrite each other. To use DynamoDB Local:

```bash
docker run -p 8000:8000 amazon/dynamodb-local:3.3.1
# apps/api/.env (and run the API on another port)
THREATLENS_STORE=dynamodb
THREATLENS_DYNAMODB_ENDPOINT_URL=http://localhost:8000
```

## Logs and alarms

In AWS the API and worker write one JSON line per request and per scan, carrying the request id the user sees in an error. Bodies, tokens and exception messages are never logged; the caller appears only as a short hash. Terraform adds 8 CloudWatch alarms (API 5xx and p95 latency, unhandled errors, failing scan attempts, Lambda crashes, a dead-letter message, a scan waiting over 3 hours) and one dashboard, all inside the free tier.

## Limitations

- **Never deployed.** The Terraform passes `validate`, tflint and Trivy, but no `apply` has run, so Cognito, the Lambdas, SQS and the alarms have only been tested with recorded-shape responses and local stand-ins.
- **AI drafting hasn't been demoed here.** It works against the API in tests with a fake client; a real draft costs money and needs a key.
- The repo scan reads only `requirements*.txt`, `package-lock.json` and CycloneDX files. A repo with just `pnpm-lock.yaml`, `uv.lock` or `yarn.lock` gets a scan that names those files but doesn't check them (the first two work as uploads). Private repos aren't supported, and without a GitHub token the worker gets about 30 repo scans an hour.
- Scans depend on OSV, EPSS and KEV being up. When one isn't, the scan says it's partial instead of failing, but the ranking is weaker.
- EPSS is a probability for the next 30 days across the internet, not for your deployment. A reachable, internet-facing package matters more than a build tool with the same score, and ThreatLens doesn't know which is which.
- There's no remediation checklist yet (the original plan grouped fixes by secure-SDLC phase); a finding shows its fixed version and links, and that's all.

## License

MIT
