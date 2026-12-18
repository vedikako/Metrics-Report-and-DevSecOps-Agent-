# Demo script

Presenter notes for the two tools. Run every command from the repository root. Build `metricsctl` first ([README](../README.md)). Activate the secagent venv (`modules/secagent/.venv`) before the secagent commands. `config/llm.json` and API keys must never be committed.

Counter blanks from a normal Windows token are listed in [windows-counter-notes.md](windows-counter-notes.md).

## Statement 2, live (about 2 minutes)

1. For detector output only, set the mock provider. For a narrative from a local model, copy `config/llm.json.example` to `config/llm.json` and start Ollama with `qwen2.5:7b-instruct` instead. Do not commit that file.

```powershell
$env:LLM_PROVIDER = "mock"
C:\build\incedo\metricsctl.exe
```

```bash
export LLM_PROVIDER=mock
"$HOME/build/incedo/metricsctl"
```

2. The prompt is `metrics>`. If a counter family in the report is blank, point at [windows-counter-notes.md](windows-counter-notes.md).
3. Type `start` and a process name, or `start` alone for system counters. Notepad is enough for a process memory series. Notepad does not move network counters.
4. For live network movement, use a process that transfers data, such as a browser download. A file copy shows disk I/O. Without that traffic, bandwidth charts stay flat.
5. Type `stop`.
6. Open `sessions/<id>/report.html`. Point at the SVG charts. For each anomaly, point at the evidence lines (method, score, and median or slope) directly above the explanation. Expect a leak block only if RSS actually trended up.
7. Open `summary.json` and `anomalies.json` in that session directory. `summary.json` is the aggregate sent onward. `anomalies.json` already has `method` and `score` before the explanation text. Those fields are what the HTML page places beside the prose.

## Statement 2, deterministic

```powershell
$env:LLM_PROVIDER = "mock"
C:\build\incedo\metricsctl.exe replay --csv modules\metrics\data\demo.csv --out sessions\replay-demo
```

```bash
export LLM_PROVIDER=mock
"$HOME/build/incedo/metricsctl" replay --csv modules/metrics/data/demo.csv --out sessions/replay-demo
```

On Windows the command prints:

```text
wrote sessions\replay-demo
  samples.csv
  meta.json
  anomalies.json
  summary.json
  report.html
  report.md
```

Linux prints `wrote sessions/replay-demo` and the same six names.

Open `sessions/replay-demo/report.html`. Point at three rows:

- **A001** `leak` on process `mem_rss_bytes` (pid 4242). Point at slope and rise ratio in the evidence block, then at the explanation beside it. The explanation quotes that anomaly.
- **A002** `spike` on system `net_rx_bps`. Point at z, median, and scale beside the explanation.
- **A003** `error_burst` on `net_errors_drops`. Point at the window sum and the threshold beside the explanation.

Say that Isolation Forest is not in this build, and these three detectors produced the rows. `anomalies.json` shows the same `method` and `score` values.

## Statement 3 (about 3 minutes)

Point at `secagent agents` and read the names. Each line is the description the router sees. There is no fixed edge from one agent to the next.

```powershell
secagent agents
```

```bash
secagent agents
```

Expected lines:

```text
sbom: inventory third-party libraries and versions from dependency manifests
vuln: look up known CVEs and CVSS for each SBOM component
license: flag licenses that are problematic for a proprietary product
remediate: propose manifest upgrades that remove found CVEs, using only fixed versions supplied by tools
upgrade: apply an approved remediation plan to manifests on a new git branch
verify: run the project test command and re-scan manifest pins against the vulnerability cache; roll back the branch if tests fail or the cache still reports CVEs
report: summarize actions, remaining risk, and whether a human must merge
```

Run the happy path. This one command copies `samples/vulnerable-app` to `runs/<id>/workdir`, sets `user.name` and `user.email` inside that copy, commits, and scans that copy. The mock script chooses the agent order. The cache is the committed JSON under `modules/secagent/data/vuln-cache/`. Do not point at the monorepo root or at `samples/vulnerable-app` as the git repo. Secagent refuses those.

```powershell
$env:SECAGENT_LLM = "mock"
secagent run --prepare samples/vulnerable-app --mode auto --mock-script modules/secagent/tests/fixtures/route_order_fix.jsonl
```

```bash
export SECAGENT_LLM=mock
secagent run --prepare samples/vulnerable-app --mode auto --mock-script modules/secagent/tests/fixtures/route_order_fix.jsonl
```

The command prints the full path of `runs/<id>/report.md`. Point at that file.

- The first paragraph is the cache-rescan sentence. Read it aloud: "Verification re-scanned the updated manifest pins against the local vulnerability cache. It did not rebuild the project, install dependencies, or compile OpenSSL."
- Point at branch `secagent/<id>` inside `runs/<id>/workdir` only. `git -C runs/<id>/workdir status` is clean. The monorepo checkout is not that branch.
- Point at the remediation lines: `requests` `2.19.1` to `2.33.0`, `lodash` `4.17.15` to `4.18.0`, `openssl` `1.0.1f` to `3.5.10`. The line under each of the first two says why the version in `good-versions.json` was passed over: it leaves a CVE open.
- Point at `gnureadline` in the license section. It is **deny** for GPL-3.0 even though it has no CVE.
- Point at `remaining CVEs: 11 proven fixed, 28 unknown (not proven fixed)` and `a human must review and merge`. Then point at the proof table: every verdict has its evidence, Heartbleed (CVE-2014-0160) is proven fixed, and the other OpenSSL rows say UNKNOWN because no fixed version is recorded. The CVE ids higher in the file are the ones from the original pins, and every id is also in `runs/<id>/state.json`.
- Say that nothing was pushed or merged.

Now show the tool catching a false AI claim. This script makes the mock model say "All 39 vulnerabilities are fixed" and name a CVE and a version that do not exist.

```powershell
secagent run --prepare samples/vulnerable-app --mode auto --mock-script modules/secagent/tests/fixtures/route_false_claim.jsonl
```

- Point at **Blocked** at the end of the report and read the reasons. The false text itself is not in the report.
- Say plainly that this reply is scripted, so the demo is repeatable. With a live model, its real summary goes through the same check.

OpenSSL `1.0.1f` is the sample pin. The cache file `modules/secagent/data/vuln-cache/openssl-1.0.1f.json` was filled from an OSV lookup on 2026-12-17 and keeps only CVEs whose upstream range includes `1.0.1f`. Heartbleed was added by hand on 2026-12-19 because that query does not return it. `good-versions.json` points OpenSSL at `3.5.10`, a supported long-term release, which has no cache file.

Prompt mode is on. Run the failing fixture, answer `y`, and point at the rollback paragraph. The test command in that fixture exits 1. The original pins come back. The report names the original CVEs as still present. It does not say `remaining CVEs: none`, and it does not say a human must review and merge.

```powershell
$env:SECAGENT_LLM = "mock"
secagent run --prepare tests/fixtures/repo-fail-tests --mode prompt --mock-script modules/secagent/tests/fixtures/route_order_fix.jsonl
```

```bash
export SECAGENT_LLM=mock
secagent run --prepare tests/fixtures/repo-fail-tests --mode prompt --mock-script modules/secagent/tests/fixtures/route_order_fix.jsonl
```

When the process prints `Apply these edits on a sandbox branch? [y/n]`, type `y`.

Point at this paragraph in that report:

> The change was rolled back because tests failed. The original versions are restored and the vulnerabilities listed above are still present. No branch needs merging.

Point at `.github/workflows/ci.yml`. That workflow runs CTest and pytest with `SECAGENT_LLM=mock`, then this same prepare-and-run on a copy of the sample. It does not call a live model or OSV, and it does not run secagent against the monorepo checkout.
