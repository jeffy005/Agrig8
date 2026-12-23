# Solution plan: issues #356, #357, #358, #360 (infra/ci)

Plan only. No workflow, script, config or doc file other than this one changes in this PR. Findings are from reading this fork at commit 3417ce43; nothing was built or run. The pasted text of #357, #358 and #360 is cut off in places (the end of the "What needs to be built" or "Test scenarios" lists), and #360 was pasted twice; the plan covers what is visible and says where something is missing. #359 was not part of the request.

## #356 Expiry dates on secret-scanning allowlist entries

**Where it stands.**
- `.gitleaks.toml` has five `[[allowlists]]` tables, each with a `description`: example/placeholder files (`paths`), test files (`paths`), Prisma migration SQL (`paths`), known false positives in two historical commits (`commits`) and test fixture literals (`regexes`). **None has a `# review-by:` comment.**
- `docs/secret-scan-allowlist-review.md` already defines the marker: "Add a `# review-by: YYYY-MM-DD` comment next to the entry, set to 90 days from today", with a justification template (type, entry added, review-by, reason, scope, sensitive-data check). So the format is decided; the enforcement and the existing entries are what is missing.
- `scripts/check-trivyignore-expiry.mjs` is the model: it reads `.trivyignore` line by line, requires a `# expires: YYYY-MM-DD` line before each entry, exits 1 on a missing or past date and 2 if the file is unreadable. `container-scan.yml` runs it as the first job. It has no test file; `scripts/__tests__/` holds `check-audit-waivers.test.mjs` as a pattern for testing a script (that script exports `classifyWaivers` for exactly that reason).
- `secrets-scan.yml` runs gitleaks on every push and pull request to `main` and `develop` with **no path filter**, so "run on every PR" only needs a new job there.
- `secrets-rotation-reminder.yml` runs weekly (Monday 08:00 UTC) and opens issues for secrets within **14 days** of their max age, from `backend/scripts/secrets-rotation-status.json`. That 14-day window is hard-coded in the workflow script. `docs/secrets-policy.md` describes rotation intervals (for example 90 days for the admin key) but I found no separate window for allowlist reviews, so the issue's "rotation window described in docs/secrets-policy.md" has to be defined: reuse the 14 days.

**Consequence.** The new check **fails on all five existing entries** the moment it lands. The same PR (or one before it) has to add a real `# review-by:` date to each and a dated entry in `docs/secret-scan-allowlist-review.md`. Setting five dates to "90 days from today" without review would defeat the purpose; a maintainer should confirm each entry is still needed. Two of them look broad (`docs/` and `*.md` as paths): worth narrowing at the same time.

**Steps.**
1. `scripts/check-gitleaks-expiry.mjs` (a separate script is cleaner than growing the Trivy one, which parses a different format). Export `parseAllowlists(text)` and `checkAllowlists(entries, now)`. Parse the `[[allowlists]]` tables in order, take the `description`, and require a `# review-by:` comment inside each table. Report the entry's description and line number for a missing or expired date, and for a date more than 90 days out.
2. Cross-check: every active entry's description must appear in a dated section of `docs/secret-scan-allowlist-review.md`. Decide the matching rule (the description string as a heading or table row) and write it into that doc.
3. Add the job to `secrets-scan.yml` before the gitleaks step.
4. In `secrets-rotation-reminder.yml`, add a step that runs the script in a "report expiring within 14 days" mode (a `--warn-days 14` flag) and opens or updates one tracking issue. Use the same issue-search pattern the existing reminder uses so reruns do not duplicate issues.
5. Tests in `scripts/__tests__/check-gitleaks-expiry.test.mjs` with fixture TOML: valid, expired, missing marker, malformed date, date too far out, and one entry with the marker in the wrong place. While there, add a small test for the Trivy script too.

**Risk.** Low, but TOML comments are not part of the parsed data, so a real TOML parser would drop them; parse the text, not the parsed object.

## #357 Alert on new vulnerabilities in weekly SBOM diffs

**Where it stands.** `sbom.yml` already has a weekly `vulnerability-diff` job (Monday 06:00 UTC), but it stops short of what the issue asks:
- It builds SBOMs for **backend, frontend and mobile** (npm CycloneDX), not contracts (Rust, would need `cargo-cyclonedx`).
- It downloads the SBOMs of the **latest release**, not last week's scan, and if there is no release there is no baseline. The workflow's own summary text says the diff is "a manual step for now".
- It runs Grype (installed with `curl … main/install.sh | sh`, unpinned) with `|| true` and writes a table to the step summary. Nothing parses the result.
- It uploads each week's SBOMs as `sbom-weekly-scan-<run_id>` with 90-day retention, so last week's artifact is retrievable.
- The job has `contents: read` only; creating issues needs `issues: write`.

**Other pieces.**
- `security-audit.yml` audits backend and frontend (`pnpm`) and contracts (`cargo audit`); **mobile is not audited there**. `container-scan.yml` scans only `postgres:17-alpine` and `redis:7-alpine` with Trivy in `table` format. So three scanners, three databases and different stack coverage. Correlation needs one normalised ID (CVE or GHSA) and a decision about which scanner is the source of truth for "new finding". The simplest consistent choice is to run Grype on both the current and the previous SBOM and diff the finding sets, instead of correlating against the other workflows.
- `.github/audit-waivers.json` is currently empty (`npm: []`, `cargo: []`). A waiver has `advisory`, `owner` and `expires`; `scripts/check-audit-waivers.mjs` exports `classifyWaivers(list, now)` to split active from expired. Reuse that function; do not re-implement the rules. Check how the `advisory` field is written (GHSA or CVE) before matching.
- The triage issue form (`.github/ISSUE_TEMPLATE/dependency-vulnerability-triage.yml`) has: vulnerability identifier, affected package and version, severity (Critical, High, Medium, Low, Informational), remediation owner, remediation due date, remediation plan, "exception requested?", exception justification and exception expiry. **It has no "affected stack" or "waiver status" field**, which the issue lists. Put the stack in the package line or plan text, and use the exception fields for waiver status, or add the two fields to the form.
- The API cannot submit a form; it creates a plain issue. The automation has to write the body in the same `### Label` layout the form produces, and fill the required `owner` and `due_date` fields with a placeholder owner and a due date taken from the severity rules in `docs/dependency-vulnerability-triage.md` (read it for the SLA before implementing).

**Steps.**
1. Fix the baseline: download the previous successful run's `sbom-weekly-scan-*` artifact instead of the latest release SBOM.
2. `scripts/sbom-diff.mjs`: normalise both CycloneDX files (`name@version` or purl), print added and removed components per stack. Pure function, so it is easy to test.
3. Run Grype with `-o json` on both sets; compute findings present now and absent last week, restricted to the added or changed components.
4. Drop findings covered by an active waiver (via `classifyWaivers`); fail loudly on an expired one, as the existing gate does.
5. Open one issue per new finding with a dedup key in the title or a hidden marker (`<!-- sbom-finding: GHSA-… backend -->`), searching open issues first. Add `issues: write` to the job only.
6. Add a contracts SBOM, or state clearly that contracts are covered by `cargo audit` only.
7. Pin the Grype install (version and checksum).
8. Document the flow and the dedup rule in `docs/sbom.md` and `docs/dependency-vulnerability-triage.md`.

**Tests.** A fixture diff with one vulnerable added dependency produces exactly one issue body with the expected sections; a finding covered by a valid waiver produces none; rerunning with the same finding produces no second issue. (The remaining scenarios in the issue were cut off.)

## #358 Terraform hygiene gates

**Where it stands.** `terraform.yml` **already does most of this**:
- Triggers on pull requests and pushes to `main` and `develop` for `infra/terraform/**` and the workflow itself.
- Jobs: `terraform fmt -check -recursive` (Terraform 1.7.5), `validate` as a matrix over `dev` and `staging` with `init -backend=false`, and `tflint` (with `tflint --init` for the AWS plugin) over seven hard-coded module directories plus both environments, using the root `.tflint.hcl`.
- Both environments already configure an `s3` backend with a DynamoDB lock table (`amana-terraform-locks-dev`, `amana-terraform-locks-staging`), so remote state with locking exists in the code.
- `scripts/pr-preflight.sh` exists; it prints (or with `RUN=1` runs) per-stack commands based on changed paths, and has no Terraform case.

**What is missing.**
1. **A skip-note.** The workflow-level `paths` filter means a PR that touches no Terraform file never starts the workflow, so no check appears at all. If these checks are required in branch protection, that PR would wait forever; if they are not required, nothing is lost. Decide which, as in the other infra plans.
2. **A `plan` job.** It needs AWS credentials (OIDC role is preferable to stored keys), a GitHub Environment with required reviewers for approval, and read access to the staging state. `plan` against a locked state will fail if another run holds the lock, so set `-lock-timeout`. Never run `apply`.
3. **`scripts/tf-validate.sh`** wrapping `fmt`, `init -backend=false`, `validate` and `tflint`, plus a Terraform case in `pr-preflight.sh`.
4. **A module list that finds itself.** The seven module paths in the tflint job are written out by hand, so a new module is silently skipped. Replace the list with a `find infra/terraform/modules -name '*.tf'` loop over directories.
5. **Documentation** of state storage, locking and who may break a lock. The pasted issue ends mid-sentence there, so confirm the intended owners.
6. `actions/checkout@v7`, `setup-terraform@v4` and `setup-tflint@v6` are pinned by tag here, while the other workflows pin by commit SHA; align them.

## #360 CI gate duration trend report

**Where it stands.**
- `ci.yml` has jobs named **Frontend Required Gate**, **Backend Required Gate**, and, per the issue, Mobile and Contracts equivalents, behind a `changes` job (`dorny/paths-filter`) and "Skip note (no … changes)" steps that run when the stack's output is not `true`.
- **ci.yml has workflow-level `paths` filters**, as in the other plans: a PR that touches only `docs/` never starts the workflow, so it produces no skip notes at all. The test scenario "a PR touching only `docs/` produces skip-notes for all four gates" is false as written; the real behaviour is "the workflow does not run". The test should model both layers (workflow `paths`, then the per-stack filters) and say so.
- The quarantine file is `.github/flaky-tests-quarantine.json`. The issue writes `.github/github/…`, which is a typo.
- `flaky-report.yml` runs weekly (Sunday 06:00 UTC) and downloads the last week's flake artifacts. `slo-snapshot.yml` already appends to `slo-snapshots/slo-snapshot.jsonl` with `contents: write` and a `file_pattern`, which is the pattern to copy for `ci-durations.jsonl`.
- `docs/METRICS.md` is the **frontend analytics event schema** ("privacy-safe event schema used by the frontend analytics layer"). A CI section there mixes two topics; a new `docs/ci-metrics.md` is the better place, and the issue's request can be met with a link from `METRICS.md`.

**How to measure it.** The jobs API (`GET /repos/{owner}/{repo}/actions/runs/{id}/jobs`) returns each job's `started_at`, `completed_at` and `conclusion`, and each step's `conclusion`. A gate that skipped its work still runs and succeeds, so the signal is the "Skip note" step: `success` means skipped-by-path, `skipped` means the gate did real work. Duration alone would not tell them apart.

**Steps.**
1. `scripts/ci-duration-report.mjs`: list recent `ci.yml` runs, fetch their jobs, emit one JSON line per run with the four gate durations and a `skipped` flag per gate; skip runs already recorded (key by run id and attempt).
2. A scheduled `ci-metrics.yml` that appends to `slo-snapshots/ci-durations.jsonl`, using the `slo-snapshot.yml` commit step. Confirm branch protection allows that bot push to the default branch, or open a pull request instead.
3. Rolling 7-run median and skip rate per gate, rendered into `docs/ci-metrics.md` from the same script, between marker comments so reruns replace only that block.
4. "Cost": the title says cost, the body only describes duration. If cost is wanted, estimate it from duration times the runner's per-minute price and label it an estimate; ask the maintainers whether that is wanted.
5. Tests with fixture API responses: a normal run, a skip-note run, a cancelled job, a run with a missing gate, and rerun deduplication. A separate test parses the path filters from `ci.yml` and asserts which gates run for a docs-only, backend-only and root-only change (the issue's last scenario was cut off).

## Order
1. #356 first: it is small, security-relevant, and needs the five existing entries reviewed.
2. #358: mostly already there; the module-list fix and `tf-validate.sh` are quick, the plan job needs AWS access decisions.
3. #360, then #357 (largest: baseline fix, scanner choice, issue creation).

## Not verified
Nothing was built or run. The statements about workflow behaviour (path filters, skip-note steps) are from reading the YAML, and the jobs-API fields are from memory of the GitHub API; check them against a real run before relying on them.
