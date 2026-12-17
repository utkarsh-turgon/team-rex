# Security Migration: running it for a client

The only per-client input is `clients/<client>/client-profile.yaml`
(start from `clients/TEMPLATE-client-profile.yaml`). Nothing else changes per client.

## Platform pieces used (Turgon, team-rdx)

| Step | Platform component | What happens |
| --- | --- | --- |
| 0 | Context Layer artifacts | Profile and approved lessons stored as versioned artifacts (`client-profile/<client>`, `lessons.md v1`) |
| 0 | Context Layer checkpoint | Checkpoint before the run, so the run can be rolled back |
| 1 | core task queue / session -> **orchestrator** | Intake: validate profile, clone, baseline tests, toolchain PQ check -> `intake.json` |
| 2 | core task queue / session -> **crypto-scanner** | Scan, rank by area, map to deadlines -> CycloneDX CBOM, findings, exec summary, run record |
| 2v | core `runtime.verify` | Platform runs `tools/verify_outputs.py scan`; a bad run is marked *unverified* |
| 3 | Context Layer handoff | `crypto-scanner -> remediator` handoff with the findings, status `needs_review` until a person approves |
| 3 | Context Layer knowledge graph | Findings, areas and owners written as a crypto-inventory graph |
| 4 | core task queue / session -> **remediator** | Fast lane: top P1 root cause; full lane: everything. One tested commit per fix, never pushed |
| 4v | core `runtime.verify` | Platform runs `tools/verify_outputs.py fix` (tests green, a fix done) |
| 5 | QA action items | One action item per fix; the profile's approvers approve or reject |
| 6 | Context Layer artifacts | Client package published: exec summary, CBOM, findings, remediation, patches |
| 7 | local only | Score against the client's answer key (never on the platform) and log to history.csv |

## After changing any agent config

Saving a config does not rewrite the charter (CLAUDE.md) of a running agent.
Always run `apply_project(project_id, sync='charter')` after `config_agent_upsert`.
Pass one sync value per call; a comma-separated value is rejected.

## Measured results (17 Dec 2026)

| Run | Result |
| --- | --- |
| Larkspur fast lane (new client, profile only) | 11.5 min end to end; recall 21/21; 5/5 safe items left alone; FIX-001 19/19 tests; both verify checks passed |
| AcmePay regression after the charter sync | recall 55/55 (was 53/55); 2/8 look-alike items flagged (was 3/8) |

## Lanes

* **fast** (live demo, about 5 minutes on a small codebase): intake, full scan, fix the single highest-risk P1 root cause, tests, approval, score.
* **full** (recorded proof): fix every finding; AcmePay full run = 64 findings, 21 commits.

## Clients in this repo

| Client | Profile | Code | Notes |
| --- | --- | --- | --- |
| AcmePay (payments) | `clients/acmepay/client-profile.yaml` | repo root, tag `baseline-vulnerable` | original demo, full lane |
| Larkspur Clinics (healthcare) | `clients/larkspur/client-profile.yaml` | `clients/larkspur`, tag `larkspur-baseline` | second, unseen client, fast lane |
