# Implementation Plan: Metrics Report and DevSecOps Agent (C)

## Contents

1. [Assumptions and open questions](#1-assumptions-and-open-questions)
2. [Tech stack](#2-tech-stack)
3. [Monorepo layout](#3-monorepo-layout)
4. [Statement 2 architecture](#4-statement-2-architecture)
5. [Statement 3 architecture](#5-statement-3-architecture)
6. [Shared LLM layer](#6-shared-llm-layer)
7. [Roadmap](#7-roadmap)
8. [Testing strategy](#8-testing-strategy)
9. [Demo script](#9-demo-script)
10. [Risks and mitigations](#10-risks-and-mitigations)
11. [Stretch goals](#11-stretch-goals)
12. [Confirmed decisions](#12-confirmed-decisions)

This document is the approved plan. Do not scaffold code, CMake, or sample projects until you say "start phase 0".

The repo is empty. Both assignment problems live in one monorepo as separate modules. They share only a thin LLM, config, JSON, and process-exec layer. Deterministic code finds facts. The LLM explains, summarizes, and chooses the next registered agent.

Metrics stays in C. Secagent starts designed in C. After phase 2, stop and report a C versus Python recommendation for secagent before phase 4 begins.

## 1. Assumptions and open questions

Confirmed unless you override them later.

- **Language.** You directed C. Metrics, charts, anomaly detection, and the shared LLM client are portable C11 (no VLAs; builds with `gcc/clang -std=c11` and MSVC `/std:c11`). Secagent is designed in that same C codebase. After phase 2, a written checkpoint recommends whether secagent stays in C or moves to Python. Phase 4 does not start until you answer that checkpoint. Shell scripts exist only to refresh optional vulnerability caches.
- **Your machine.** Windows is the interactive demo target (win32). Linux is a first-class build for GitHub Actions. macOS is a stretch.
- **Session UX (statement 2).** A foreground process reads `start` and `stop` from stdin. `stop` and Ctrl+C both end capture and write the report. Flags on `start` select interval, output directory, and an optional process name or PID.
- **Metrics default.** Every session records system CPU, memory, network, and process-level CPU plus memory when a process is attached. Disk I/O and per-process connection counts are in the same collector, best-effort. Per-process byte counters are not required for the first demo.
- **Windows privileges.** Phase 1 ends with a non-elevated counter check. Counters that fail without admin are documented and stored as blank fields. Memory and system interface bytes are the blockers if they need elevation.
- **Storage.** CSV is the canonical sample format. One session directory also holds `meta.json`, `anomalies.json`, `summary.json`, `report.md`, and `report.html`. No Parquet. SQLite is not in the core path.
- **Anomaly detection.** Robust z-score (median/MAD) and a memory-leak slope rule run in the first demo. Rolling-median residual is the input to the z-score. Isolation Forest is pure C, scheduled in phase 3, and is cuttable if the schedule is behind. It is never an LLM judgment.
- **Reports.** Self-contained HTML with tables and inline SVG, plus Markdown. Each anomaly shows detector evidence in the same block as the LLM explanation. PDF is a stretch. Secagent reports state that verification is a cache re-scan of manifest pins, not a rebuild or package install.
- **Replay.** A committed CSV already in the internal schema is enough to demo offline. A column-mapping file can ingest an external public CSV. Large datasets are not committed.
- **LLM.** Ollama’s OpenAI-compatible endpoint is the default (`http://127.0.0.1:11434/v1`, model `qwen2.5:7b-instruct`). If that model is too heavy, switch config to `qwen2.5:3b-instruct`. A cloud OpenAI-compatible API is the same HTTP client with a different base URL and key. Tests use an in-process mock provider.
- **Agent framework.** A custom registry plus an LLM router. Python frameworks (LangGraph, CrewAI, OpenAI Agents SDK, Google ADK) stay available as the phase-2 alternative if you accept a language change for secagent. A fully hardcoded pipeline would violate the “select from descriptions” requirement.
- **Router fallback.** If the router returns invalid JSON or an unknown agent twice, a logged degraded mode runs a fixed safe order: sbom, vuln, license, remediate, upgrade, verify, report. The normal path is not that hardcoded order.
- **Vulnerability data.** Offline JSON cache committed for the sample packages is the demo source of truth. OSV API is used when the network is allowed. Full NVD dumps are not committed; a download script can refresh a local cache later.
- **Fixes.** The upgrade agent edits allowlisted manifest pins on a local git branch. It does not `pip install`, `npm install`, or build OpenSSL. “Vulnerability gone” means a re-scan of the pins against the cache. The report says that in a fixed sentence. Installing packages is an off-by-default flag.
- **Approval.** Default `auto` commits on a sandbox branch inside the sample repo and does not push or merge. `prompt` asks y/n before the upgrade agent edits files and is cuttable if the schedule is behind. `ci` never merges; it only writes a report artifact and a branch. Rollback stays even if prompt mode is cut.
- **Sample project.** Polyglot manifests, not a built OpenSSL or a JDK requirement: old `requests`, a GPL Python package, old `lodash`, an OpenSSL version file, and an optional `pom.xml` for log4j. Exact CVE ids are taken from the cache at implementation time, after a lookup, and are not invented in prompts.
- **Workspace.** The project lives under OneDrive. The build directory should be local if file locking slows the build; that is an operational note, not a design change.
- **Schedule.** Estimates below include a 30 percent buffer. Isolation Forest and prompt-mode approval are the two named cuts.
- **Scope.** Working vertical slices beat coverage. Disk charts, NVD bulk data, CycloneDX, notifications, and macOS wait until the two demos work.

## 2. Tech stack

**C11 + CMake for metrics.** Matches the assignment preference and your instruction. The collector, detectors, and report writer stay one C binary. Alternative considered: Python for analysis, with C only as a collector. That remains rejected for statement 2. Cost: no pandas or scikit-learn. Mitigation: small pure-C statistics and hand-written SVG.

**Secagent language is gated.** The current design is the same C registry and router. After phase 2, compare that experience with moving only secagent (and, if useful, the HTTP LLM client) to Python. Metrics does not move. Phase 4 uses whichever language you confirm at that checkpoint.

**Agent runtime: custom registry + LLM router.** Each agent is a name, a natural-language description, and a callable. The orchestrator sends the catalog and a state digest to the LLM and executes only a name that exists in the registry and passes a deterministic policy check. Alternatives if the checkpoint chooses Python: LangGraph, CrewAI, OpenAI Agents SDK, Google ADK. Embeddings-only routing needs a local embedding model and is weaker at multi-step goals.

**HTTP: libcurl. JSON: vendored cJSON.** Curl talks to Ollama, optional cloud APIs, and OSV, including HTTPS. cJSON is two files, MIT, no package manager. Alternative: a hand-rolled HTTP client. Rejected because TLS on Windows and Linux would dominate the schedule. Git and test commands are spawned with argument arrays (`CreateProcessW` / `posix_spawn`), not a shell string. If secagent moves to Python, that module would use the language’s HTTP and JSON libraries instead, and curl would remain only if the C metrics tool still calls the LLM.

**Metrics: OS APIs, not psutil.** Windows: `GetIfTable2`, `GetExtendedTcpTable`, `GlobalMemoryStatusEx`, `GetProcessMemoryInfo`, `GetProcessTimes`, `GetProcessIoCounters`, `GetSystemTimes`. Linux: `/proc/meminfo`, `/proc/stat`, `/proc/net/dev`, `/proc/net/snmp`, `/proc/<pid>/stat`, `/proc/<pid>/status`, `/proc/<pid>/io`. Rates come from counter deltas over the sample interval. A cumulative counter that decreases is a wrap or reset: that rate cell is left blank. Alternative: bundling a C port of psutil. Unnecessary for this counter set.

**Anomaly detection: pure C.** Modified z-score with median and MAD, session-level leak regression, and a small Isolation Forest (about 100 trees, subsample 256, depth `ceil(log2(sample_size))`, score = mean path length) unless that forest is cut. Alternative: shelling out to Python for scikit-learn. Rejected for the metrics binary.

**Reports: HTML + SVG written in C, plus Markdown.** No gnuplot, no browser automation. Each anomaly block contains the detector fields and the explanation together. Alternative: PDF via libharu. Stretch only.

**LLM providers: one OpenAI-compatible client.** Ollama and cloud APIs differ only by `base_url`, `model`, and `api_key` in config. Alternative: separate Ollama-native and OpenAI code paths. The chat-completions shape is enough.

**CI: GitHub Actions on `ubuntu-latest`.** Builds with gcc, runs unit tests, replay golden tests, and the sample-repo agent test against the offline cache. No live packet capture on the runner. Alternative: Azure Pipelines. Not needed. The workflow language follows the checkpoint if secagent moves.

**Tests: a few C files with a tiny assert harness in-tree.** No CMocka/Unity dependency unless a test becomes unreadable. LLM calls in tests are the mock provider.

**Collector as a library.** [modules/metrics/include/metrics.h](modules/metrics/include/metrics.h) exports `metrics_init`, `metrics_start`, `metrics_stop`, `metrics_shutdown`. The CLI is a thin caller. This is the C `init/start/stop` surface the assignment described.

## 3. Monorepo layout

```
CMakeLists.txt
vcpkg.json                      curl only
README.md
config/llm.json.example
config/policy.json              license deny-list, approval mode, manifest allowlist
config/replay-map.example.json
docs/IMPLEMENTATION_PLAN.md
docs/windows-counter-notes.md   written at the phase-1 exit check
docs/LANGUAGE_CHECKPOINT.md     written after phase 2, before phase 4
shared/include/                 llm.h, config.h, json_util.h, log.h, proc.h
shared/src/                     openai_compat client, mock provider, json helpers, spawn
shared/prompts/                 explain.txt, route.txt, remediate.txt, report.txt
modules/metrics/include/        public metrics.h plus internal headers
modules/metrics/src/cli.c
modules/metrics/src/session.c
modules/metrics/src/collector_windows.c
modules/metrics/src/collector_linux.c
modules/metrics/src/collector_replay.c
modules/metrics/src/csv_store.c
modules/metrics/src/anomaly.c
modules/metrics/src/iforest.c   omitted if Isolation Forest is cut
modules/metrics/src/summary.c
modules/metrics/src/explain.c
modules/metrics/src/report_html.c
modules/metrics/src/chart_svg.c
modules/metrics/data/           demo CSV, golden anomalies
modules/secagent/include/
modules/secagent/src/main.c
modules/secagent/src/registry.c
modules/secagent/src/orchestrator.c
modules/secagent/src/state.c
modules/secagent/src/policy.c
modules/secagent/src/agents/    sbom, vuln, license, remediate, upgrade, verify, report
modules/secagent/src/tools/     manifest parsers, osv client, nvd cache, git, test runner
modules/secagent/data/vuln-cache/   offline CVE records for sample pins
samples/vulnerable-app/         requirements.txt, package.json, openssl.version, optional pom.xml, good-versions.json, C test target
tests/                          unit tests, fixtures/repo-fail-tests, llm golden responses
scripts/fetch_vuln_cache.sh     optional; curl only, not product logic
scripts/fetch_vuln_cache.ps1
.github/workflows/ci.yml
third_party/cJSON/
sessions/                       gitignored runtime output
```

`metrics` and `secagent` do not include each other’s headers. Both link `shared` while secagent remains C. The sample app is data plus a tiny C test binary so verify can run without JDK, npm, or a real OpenSSL build. If the checkpoint moves secagent to Python, `modules/secagent/` becomes a Python package and the C tree above is the metrics layout only.

## 4. Statement 2 architecture

### Components

- **CLI / session controller.** Prints a prompt. `start [process]`, `status`, `stop`. Default interval 1 second. Output `sessions/<utc>/`.
- **Collector interface.** `collector_open`, `collector_sample`, `collector_close`. Windows and Linux backends. A replay backend implements the same sample struct so detection and reporting never special-case the source. Cumulative counters (interface bytes, packets, errors, drops, and disk bytes) become rates from the delta over the sample interval. Gauges such as CPU percent and RSS are stored as read. If a cumulative counter decreases, treat that as a wrap or reset: do not emit a negative or wrapped rate. Skip that rate sample and write a blank cell. The next interval uses the new reading as the baseline. A unit test feeds a series that rises and then drops, and expects a blank rate on the drop and no negative rate.
- **Process attach.** `--pid` or a name. Multiple name matches abort with the PID list. Record that process’s CPU percent, working set / RSS, virtual size, and disk read/write bytes. System network counters still record for the same timestamps. Connection count for that PID comes from the TCP owner table when the OS allows it; otherwise the field is blank and the report says so.
- **CSV store.** Append-only. Header is the contract for replay. Failed counters are empty cells, not zeros.

Columns: `timestamp_ms`, `scope` (`system` or `process`), `pid`, `process_name`, `cpu_percent`, `mem_rss_bytes`, `mem_vms_bytes`, `mem_percent`, `disk_read_bps`, `disk_write_bps`, `net_rx_bps`, `net_tx_bps`, `net_rx_pps`, `net_tx_pps`, `net_rx_errors`, `net_tx_errors`, `net_rx_drops`, `net_tx_drops`, `tcp_established`.

- **Detectors.** Run at `stop` over the CSV, not on each sample, so a short session stays simple. Point spikes and session-level leaks are separate.
- **Summarizer.** Builds a small JSON document for the LLM: duration, per-metric min/max/mean/p95, top process, and the anomaly list (id, metric, time, method, score, before/after). Raw samples are not sent.
- **Explainer.** Calls the shared LLM with [shared/prompts/explain.txt](shared/prompts/explain.txt). Drops any insight whose `anomaly_id` is not in the detector output.
- **Report writer.** Markdown plus a self-contained HTML page: summary, SVG time series for memory, CPU, and bandwidth with anomaly markers, then one block per anomaly. The block keeps detector evidence beside the explanation. Evidence is `method`, `score`, metric, timestamp, and the numbers that fired the rule (median and MAD, or slope, rise ratio, start, and end). The explanation is the grounded LLM severity, text, and recommendation. If the LLM call fails, the evidence block still renders and the explanation slot says the narrative was unavailable.

### Data flow

```mermaid
flowchart TD
  stdin[StdinStartStop] --> session[SessionController]
  session --> live[PlatformCollector]
  session --> replay[ReplayCollector]
  live --> csv[CsvStore]
  replay --> csv
  csv --> detect[AnomalyPipeline]
  detect --> anomalies[AnomalyJson]
  csv --> summary[StatsSummarizer]
  anomalies --> summary
  summary --> llm[LlmExplainer]
  llm --> insights[GroundedInsights]
  anomalies --> report[HtmlAndMarkdown]
  insights --> report
  summary --> report
```

### Anomaly pipeline

```mermaid
flowchart LR
  series[MetricSeries] --> mad[ModifiedZScore]
  series --> leak[LeakSlopeRule]
  series --> iforest[IsolationForest]
  mad --> fuse[UnionOfHits]
  leak --> fuse
  iforest --> fuse
  fuse --> out[AnomalyRecords]
```

If Isolation Forest is cut, the forest node is absent and fusion is the union of z-score, leak, and error-burst hits.

Rules, all deterministic:

- **Spike.** Modified z = `0.6745 * (x - median) / scale` on a trailing window of 60 samples, minimum 15 samples. `scale = max(MAD, 0.01 * abs(window median), epsilon)` with `epsilon` default `1e-9`. Flag when `abs(z) >= 3`. Store the z, the window median, and the scale used. This is the rolling-median detector. The floor keeps a flat or near-flat window from dividing by zero and from flagging noise smaller than about 1 percent of the median. A unit test runs a perfectly flat series of at least 15 samples and expects zero anomalies.
- **Memory leak.** On system RSS and attached-process RSS for the whole session. Flag when the ordinary-least-squares slope is positive, at least 75 percent of steps increase, the last value is at least 1.25 times the first, and the second half has no drop larger than 10 percent of the range. Record slope, rise ratio, start, and end. A leak is a rising series that does not come back down, not a single spike.
- **Error burst.** Sum of interface error or drop deltas over any 10 consecutive seconds above a small absolute threshold (default 20). Threshold is config.
- **Isolation Forest (phase 3, cuttable).** Multivariate row of cpu, mem_percent, rx_bps, tx_bps, errors. Flag high anomaly scores. A hit from any detector is kept. The record names which method fired. The LLM does not add detections. Skip this detector when the schedule rule in section 7 says to cut it. Golden replay tests for spike, burst, and leak still run.

### LLM prompt

System prompt: explain only the supplied anomalies; do not invent metrics, times, CVEs, or causes not implied by the stats; output JSON `{summary, insights:[{anomaly_id, explanation, severity, recommendation}]}`. User content is `summary.json`, capped around 6 KB. If the session is long, the summarizer already reduced it to aggregates plus at most 20 anomalies. One retry on invalid JSON. Severity is constrained to `info|warning|high`. Unknown ids are stripped. The report still prints detector evidence for every anomaly the model skips.

### Replay mode

`metricsctl replay --csv file.csv --map map.json --out dir` runs the same detect, explain, and report path. The map renames external headers onto the internal columns and sets units (bytes vs bits, cumulative vs rate). The committed demo file includes a flat baseline, one bandwidth spike, one error burst, and one monotonic memory ramp so the demo does not depend on a live leak.

### Phase-1 Windows privilege check

Run `metricsctl` from a normal user token, with no elevation prompt. Sample about 30 seconds. For each counter family, record the API, the result (`ok`, `blank`, or the error code), and whether a second elevated trial was needed to learn the cause. Write [docs/windows-counter-notes.md](docs/windows-counter-notes.md).

Families: system memory, system CPU, process memory, process CPU, interface bytes in/out, interface errors, interface drops, TCP established, per-process TCP count, disk read/write.

Phase 1 passes when system memory and system interface bytes are `ok` without admin. Every other failure is written down and left blank in the CSV. A failure of memory or interface bytes without admin is a blocker to report before phase 2.

## 5. Statement 3 architecture

### Agent catalog

Registration is data plus a callable. The description string is what the router sees. Inputs and outputs are JSON merged into the run state.

- **sbom.** Description: inventory third-party libraries and versions from dependency manifests. Input: repo path. Output: components `{name, version, ecosystem, manifest, purl}`. Tools: manifest parsers for `requirements.txt`, `package.json`, `openssl.version`, `pom.xml`.
- **vuln.** Description: look up known CVEs and CVSS for each SBOM component. Input: components. Output: findings `{purl, cve, cvss, fixed_versions[]}` copied from cache or OSV only. Tools: offline cache, optional OSV `POST /v1/query`.
- **license.** Description: flag licenses that are problematic for a proprietary product. Input: components. Output: `{name, license, verdict}` where verdict is deny or allow. Tools: `config/policy.json` and license fields stored beside the cache. Default deny list: GPL-2.0, GPL-3.0, AGPL-3.0, SSPL-1.0.
- **remediate.** Description: propose manifest upgrades that remove found CVEs, using only fixed versions supplied by tools. Input: findings plus `good-versions.json`. Output: actions `{manifest, package, from, to, cves}`. Tools: fixed-version list. LLM phrasing is allowed; versions not in the tool list are discarded.
- **upgrade.** Description: apply an approved remediation plan to manifests on a new git branch. Input: actions. Output: branch name, commit, files touched. Tools: git, allowlisted file edits.
- **verify.** Description: run the project test command and re-scan manifest pins against the vulnerability cache; roll back the branch if tests fail or the cache still reports CVEs. Input: branch and previous findings. Output: `{tests_passed, remaining_cves, rolled_back, verification: cache-rescan}`. Tools: test spawn, vuln cache, git reset. This step does not install packages, rebuild native dependencies, or compile OpenSSL.
- **report.** Description: summarize actions, remaining risk, and whether a human must merge. Input: full state digest. Output: markdown report. Tools: none beyond the state file. The writer deletes any CVE id or version that does not appear in state. The report begins with this fixed sentence, not an LLM paraphrase: "Verification re-scanned the updated manifest pins against the local vulnerability cache. It did not rebuild the project, install dependencies, or compile OpenSSL."

### Orchestrator

```mermaid
flowchart TD
  start[RunGoal] --> loop[BuildStateDigest]
  loop --> route[LlmRouter]
  route --> check{NameInRegistryAndPolicyOk}
  check -->|no| retry[RetryOnceThenDegrade]
  check -->|yes| call[CallAgent]
  call --> merge[ValidateAndMergeState]
  merge --> more{FinishOrMaxSteps}
  more -->|continue| loop
  more -->|done| done[WriteReport]
  retry --> call
```

The router prompt lists each agent as `name: description` plus the state digest and the last tool error. Response schema: `{action: call|finish, agent, reason, input}`. The orchestrator rejects names that are not registered. Policy, not the prompt, enforces prerequisites: vuln and license require an SBOM; remediate requires findings; upgrade requires a non-empty plan and approval; verify requires an upgrade result. Max 12 agent calls. Every call appends `{ts, agent, reason, input, output}` to `state.json`.

There is no function in the orchestrator that calls the seven agents in order. The degraded fallback is a separate function used only after two router failures, and the report says the run was degraded.

In `auto` mode the approval check passes without a question and the upgrade stays on the sandbox branch. In `prompt` mode the check prints the plan and waits for `y`. If prompt mode has been cut, policy treats the run as `auto`.

### State schema

One JSON document in `runs/<id>/state.json`: `run_id`, `repo`, `mode` (`auto|prompt|ci`), `goal`, `sbom`, `vulnerabilities`, `licenses`, `plan`, `upgrade`, `verify`, `report_path`, `history`. Agents receive the document and return a patch for their own key. The orchestrator rejects patches that write another agent’s key. `verify.verification` is always `cache-rescan`.

### Tool integrations

- **OSV:** batch query by package name and ecosystem. Parse `vulns[].id`, CVSS, and `affected[].ranges` fixed events. Timeout 10 seconds. On failure, use the cache and record `source: cache`.
- **NVD:** optional local JSON files keyed by CVE id. The hot path never calls the NVD REST API, which avoids the 5-requests-per-30-seconds anonymous limit.
- **Licenses:** policy file plus a small license table for the sample packages. Unknown license becomes `unknown`, not allow.
- **Git:** Before any git command that mutates files, resolve `--repo` to a canonical path and run `git rev-parse --show-toplevel` there. Refuse to run unless that toplevel equals the target path and `git status --porcelain` is empty. Also refuse when the toplevel is this monorepo (it contains `modules/metrics` or `modules/secagent`). On success, `git checkout -b secagent/<runid>`, commit only allowlisted manifests, and `git reset --hard <parent>` on failed verify. No `push`, no `merge`, no `clean -fd`. Demo, CI, and e2e tests do not point secagent at the monorepo or at `samples/vulnerable-app` in place. `secagent prepare --sample <path>` is the only creator of `runs/<id>/workdir`: it copies the sample, runs `git init`, sets a local identity, makes the initial commit, and prints the workdir path. `secagent run --prepare <sample>` calls prepare and then run, so the demo stays one command. Tests and CI call the same prepare command. Identity is local to that repo only: `git -C <workdir> config user.name secagent` and `git -C <workdir> config user.email secagent@localhost`. Never `git config --global`. A fresh `git init` plus commit then works on CI and on machines with no global user.name or user.email.
- **Tests:** command from repo file `secagent-test.txt` or a default of the CMake test target, executed inside the workdir copy. Timeout 60 seconds. Non-zero exit triggers rollback. The test command checks that the sample still parses; it is not a rebuild of the pinned libraries.

### Safety

- Git root check: `git rev-parse --show-toplevel` must equal the target repo path. A nested path whose root is the monorepo is rejected. The monorepo root itself is rejected. A dirty tree is rejected.
- Workdir: `secagent prepare` creates `runs/<id>/workdir`. Demo, CI, and e2e operate only on that copy. The copy is the only repository secagent is allowed to branch, commit, or reset. Its `user.name` and `user.email` are set with `git -C <workdir> config`, not a global git config.
- Manifest allowlist: `requirements.txt`, `package.json`, `openssl.version`, `pom.xml`. `good-versions.json` is read-only.
- Path checks: edits stay inside that workdir root.
- Approval: `prompt` prints the plan and waits for `y`, unless that mode was cut. `auto` skips the question and still stays on the sandbox branch. `ci` is the same as `auto` plus a machine-readable result file for the workflow.
- Secrets: API keys stay in the environment. Logs store redacted headers.
- The LLM never supplies a shell command. Test commands come from the repo file or the default, not from model output.

### CI

[.github/workflows/ci.yml](.github/workflows/ci.yml) on push, pull request, and `workflow_dispatch`:

1. Configure CMake and build `metricsctl`, tests, and secagent when secagent is still C.
2. `ctest` including replay golden output and the sample-repo run with `SECAGENT_LLM=mock` and the offline cache. The sample run calls `secagent prepare`, which copies `samples/vulnerable-app` to `runs/<id>/workdir`, sets local `user.name` and `user.email`, and commits. It does not run secagent against the monorepo checkout and does not change global git config.
3. Upload `runs/**/report.md` as an artifact. The artifact includes the cache-rescan sentence.
4. The workflow does not merge and does not call a live LLM.

### Example autonomous run

This trace is one happy path the router can choose. It is not compiled in as the call order.

```mermaid
sequenceDiagram
  participant CLI
  participant Orch as Orchestrator
  participant LLM as LlmRouter
  participant State
  participant Tools

  CLI->>Orch: run runs/id/workdir mode auto
  Orch->>LLM: catalog plus empty state
  LLM-->>Orch: call sbom
  Orch->>Tools: parse manifests
  Tools-->>State: requests lodash openssl licenses
  Orch->>LLM: digest
  LLM-->>Orch: call vuln
  Orch->>Tools: cache or OSV
  Tools-->>State: CVE records only from tools
  Orch->>LLM: digest
  LLM-->>Orch: call license
  Orch->>Tools: policy compare
  Tools-->>State: GPL deny
  Orch->>LLM: digest
  LLM-->>Orch: call remediate
  Orch->>Orch: drop versions not in tool list
  LLM-->>Orch: call upgrade
  Note over Orch: auto mode skips y or n and stays on sandbox branch
  Orch->>Tools: git branch and manifest edit
  Orch->>LLM: digest
  LLM-->>Orch: call verify
  Orch->>Tools: test command and cache rescan
  Note over Tools: rescan compares pins to the cache and does not rebuild
  alt tests fail or CVE remains
    Orch->>Tools: git reset hard
  end
  Orch->>LLM: digest
  LLM-->>Orch: call report
  Orch-->>CLI: report.md with cache-rescan sentence and branch name
```

## 6. Shared LLM layer

Interface in [shared/include/llm.h](shared/include/llm.h):

- `llm_create(config)` chooses `mock`, `openai_compat` (Ollama or cloud).
- `llm_complete_json(llm, system, user, schema_hint, out_json)`.
- Temperature 0. Timeout 60 seconds. Response size cap 32 KB.

Config file `config/llm.json` (gitignored) copied from the example, overridable by `LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`.

Validation: parse JSON, require the keys named in the schema hint, check enums, then apply the caller’s grounding rules (known anomaly ids, known agent names, known versions). On failure, retry once with the parser error appended to the user message. Then return an error the caller handles. The mock provider reads a fixture file keyed by the system-prompt name so tests are stable.

Logging: JSONL, one object per call, with provider, model, latency, token-free byte sizes, router `reason`, and validation result. Prompts live in [shared/prompts/](shared/prompts/) so they can be reviewed without reading source strings.

Local models are weaker at routing and strict JSON. The design keeps them inside a small decision: pick a name, or phrase an explanation of numbers already computed. Detectors, CVE records, licenses, diffs, and tests do not depend on the model being right. Cloud versus local is a config switch, not a code change. Expect more retries and more degraded-mode runs on a 3B model; the report must show that. Detector evidence stays in the report even when the explanation is thin.

The phase-2 checkpoint may recommend a Python HTTP client for secagent. The metrics explainer keeps this C interface either way.

## 7. Roadmap

Estimates are for one developer. Base effort is about 13 working days. A 30 percent buffer makes the planning figure **17 working days**. Statement 2 is showable after phase 2. Statement 3 scan is showable after phase 4, and phase 4 waits for your answer to the language checkpoint.

Buffered figures are `ceil` to one decimal of base times 1.3. "Behind" means a phase’s actual finish is past its buffered budget, or the sum of finishes through the previous phase is past the cumulative buffer. When that happens, drop the cuttable items before starting them and note the cut in the phase record. Replay, auto sandbox mode, rollback, the cache-rescan wording, and the language checkpoint stay.

- Phase 0: base 0.5 day, buffered 0.7. Cumulative buffer 0.7.
- Phase 1: base 2.5 days, buffered 3.3. Cumulative buffer 4.0.
- Phase 2: base 2.0 days, buffered 2.6. Cumulative buffer 6.6. Includes the language checkpoint.
- Phase 3: base 1.5 days, buffered 2.0. Cumulative buffer 8.6. About 1.0 / 1.3 of that is replay. About 0.5 / 0.7 is Isolation Forest, **cuttable**.
- Phase 4: base 3.0 days, buffered 3.9. Cumulative buffer 12.5. Starts only after you accept the checkpoint.
- Phase 5: base 2.5 days, buffered 3.3. Cumulative buffer 15.8. About 0.5 / 0.7 is prompt-mode y/n, **cuttable**. Auto mode, cache re-scan, and rollback stay.
- Phase 6: base 1.0 day, buffered 1.3. Cumulative buffer 17.1.

Cutting both optional items removes about 1.3 buffered days. The remaining plan is about 15.8 working days.

### Phase 0 — Skeleton (base 0.5 day, buffer 0.7)

- [ ] CMake project, vendored cJSON, curl via vcpkg or system package
- [ ] Config loader, JSONL log, mock LLM that returns fixture JSON
- [ ] `llm_complete_json` with one retry
- **Deliverable:** both targets configure and the mock LLM test passes
- **Done when:** `ctest` runs one test that feeds a bad JSON fixture, sees a retry, then accepts the second fixture

### Phase 1 — Live capture slice (base 2.5 days, buffer 3.3)

- [ ] Public `metrics_init/start/stop/shutdown` and interactive CLI
- [ ] Windows collector: system CPU, memory, interface bytes/errors/drops, TCP established; process CPU and RSS by pid or name
- [ ] Linux `/proc` collector for the same fields
- [ ] CSV session writer and a basic HTML page with one memory SVG and a raw table
- [ ] Non-elevated Windows counter check written to [docs/windows-counter-notes.md](docs/windows-counter-notes.md)
- **Deliverable:** `metricsctl` on your laptop, plus the counter notes
- **Done when:** you type `start`, wait 30 seconds, type `stop`, and the HTML shows a memory series and non-zero network counters without an LLM; the notes file lists every counter family as ok or failed from a non-admin shell; system memory and interface bytes succeeded without admin

### Phase 2 — Detection and explanation (base 2.0 days, buffer 2.6)

- [ ] Modified z-score, leak rule, error-burst rule
- [ ] Summarizer and explainer with grounding
- [ ] Markdown and HTML reports where each anomaly block places detector evidence beside the LLM explanation
- [ ] Injection fixture: synthetic ramp and spike
- [ ] Language checkpoint written to [docs/LANGUAGE_CHECKPOINT.md](docs/LANGUAGE_CHECKPOINT.md) and summarized in chat
- **Deliverable:** report that shows evidence and explanation together, plus the checkpoint
- **Done when:** the leak fixture is flagged `method=leak`, a flat fixture is not, a mocked LLM insight that cites a fake anomaly id is removed, the HTML block for the leak shows slope and rise ratio next to the explanation text, and the checkpoint has been sent to you

**Language checkpoint (required before phase 4).** Phase 3 may proceed while you read it, because phase 3 is still metrics. The note covers:

- What was slow or brittle in C during phases 0–2: JSON, HTTP, SVG, Windows headers, and test friction
- Remaining secagent work if it stays C
- Remaining work if secagent moves to Python (recommended framework, what stays in the C shared library, how the sample repo and CI change)
- A single recommendation
- Wait for your decision before any secagent code

### Phase 3 — Replay and Isolation Forest (base 1.5 days, buffer 2.0)

- [ ] Replay collector and column map
- [ ] Committed demo CSV with known events
- [ ] Pure-C Isolation Forest and a golden score test on a tiny matrix, unless the schedule rule cuts it
- **Deliverable:** `metricsctl replay` writes the same report type as live capture
- **Done when:** replay of the committed CSV matches `golden-anomalies.json` for spike, burst, and leak ids. Isolation Forest is done when that golden file also contains a seeded forest hit, or when the phase record says the forest was cut

### Phase 4 — Agent scan slice (base 3.0 days, buffer 3.9)

Starts only after you accept the language checkpoint.

- [ ] Registry, policy, state file, orchestrator loop, in the language you chose
- [ ] `secagent prepare` copies a sample to `runs/<id>/workdir`, sets local git identity, and makes the initial commit. `run --prepare` calls it so the demo is one command.
- [ ] SBOM, vuln cache, license, report agents
- [ ] Sample vulnerable app and offline cache built from a real OSV lookup during implementation
- [ ] Report template includes the fixed cache-rescan sentence
- [ ] Mock router fixtures, including a fixture that calls license before vuln, to prove order is data-driven
- **Deliverable:** `secagent run --mode auto` on a `runs/<id>/workdir` copy of the sample, no file modifications yet (policy stops before upgrade because remediate is not registered until phase 5, or upgrade is registered but policy is `scan-only`). A run pointed at the monorepo is refused.
- **Done when:** the report lists cached CVEs for the sample pins and a GPL deny, the cache-rescan sentence is present, and a unit test passes with a mock route order that is not sbom-then-vuln-then-license

### Phase 5 — Fix, test, rollback (base 2.5 days, buffer 3.3)

- [ ] Remediate with version grounding, upgrade on a branch, cache re-scan verify, rollback
- [ ] `prompt` mode y/n, unless the schedule rule cuts it
- [ ] Fixture repo whose test command exits 1
- **Deliverable:** end-to-end sandbox fix whose report states the verification limit
- **Done when:** the happy sample ends with bumped pins, a cache re-scan with zero remaining sample CVEs, and a branch; the report contains the fixed cache-rescan sentence; the failing fixture ends with `rolled_back=true` and the original pins restored. Prompt mode is done when a `prompt` run waits for `y`, or when the phase record says it was cut and `auto` still refuses push and merge

### Phase 6 — CI and demo polish (base 1.0 day, buffer 1.3)

- [ ] GitHub Actions workflow and artifact upload
- [ ] README build steps for Windows (MSYS2 or VS plus vcpkg) and Linux, including a link to the Windows counter notes
- [ ] Demo script checked against the README, including the evidence layout and the cache-rescan sentence
- **Deliverable:** green CI on a pushed branch
- **Done when:** the workflow’s test run covers anomaly goldens and the mock secagent e2e without a network call to OSV or a live LLM, and the uploaded report contains the cache-rescan sentence

## 8. Testing strategy

- **Unit.** CSV parse, modified z-score with the MAD floor, leak rule boundaries (rising-then-drop is not a leak; slow ramp is), a perfectly flat series that expects zero anomalies, a cumulative counter that decreases and expects a blank rate and no negative rate, JSON schema retry, policy prerequisites, the git toplevel and clean-tree refusal, manifest parsers, version grounding (model output `9.9.9` is dropped).
- **Golden files.** `modules/metrics/data/demo.csv` and `golden-anomalies.json`. Isolation Forest uses a fixed seed when it is built. The golden file’s required ids are spike, burst, and leak even if the forest is cut.
- **Injection.** A test builds a series in memory, runs the detector, and expects one leak and one bandwidth spike. A second test replays that CSV through the public API. The rendered report fixture contains the slope next to the explanation for that leak id.
- **Agent e2e.** `secagent prepare --sample samples/vulnerable-app` creates `runs/<id>/workdir` with a local `user.name` and `user.email` and a clean first commit. Run secagent only on that copy. Mock LLM returns a scripted sequence. Assert CVE ids equal the cache, branch exists inside the copy, manifests match `good-versions.json`, report file exists, and the report contains the exact cache-rescan sentence. Assert global git config was not changed. A second case points `--repo` at the monorepo and expects an immediate refusal with the monorepo tree unchanged.
- **Rollback e2e.** `secagent prepare` on `tests/fixtures/repo-fail-tests` creates its own `runs/<id>/workdir`. The test command returns 1. Assert that workdir's git HEAD is the initial commit and state says rolled back. This test uses `auto` so it still applies if prompt mode is cut. The monorepo checkout is not the target.
- **Router freedom.** Two mock scripts with different legal orders. Assert the orchestrator follows each script. A third script names `agent_does_not_exist` and expects rejection plus retry.
- **LLM.** No test hits the network. A single manual checklist in the README covers one Ollama run.
- **Platform.** Phase 1 writes [docs/windows-counter-notes.md](docs/windows-counter-notes.md) from a non-elevated Windows run. CI uses replay and secagent, which are platform-independent. Linux collector gets a parse test against committed `/proc` fixture text files so CI can test the parser without claiming those files are the live `/proc`.

## 9. Demo script

**Statement 2, live (about 2 minutes)**

1. Start Ollama with the configured model, or set the mock provider if you only want detector output.
2. Run `metricsctl` from a normal Windows terminal. Mention [docs/windows-counter-notes.md](docs/windows-counter-notes.md) if any counter was blank without admin.
3. Type `start` and name a process you launch for memory and CPU, or start with no process for system-only. Notepad is enough for a process memory series. Notepad does not move network counters.
4. For live network movement, start a process that does real traffic, such as a browser download. A file copy shows disk I/O. Without that traffic, bandwidth charts stay flat and that is expected.
5. Type `stop`.
6. Open `sessions/<id>/report.html`. Expect SVG charts. For each anomaly, show the evidence column (method, score, median or slope) immediately beside the LLM explanation. Expect a leak block only if RSS actually trended up.
7. Show `summary.json` is small and `anomalies.json` has `method` and `score` filled before the LLM text. Those same fields are what the report places beside the prose.

**Statement 2, deterministic**

1. Run `metricsctl replay --csv modules/metrics/data/demo.csv --out sessions/replay-demo`.
2. Expect the golden spike, error burst, and memory-leak rows. For each row, the explanation quotes that anomaly id and sits next to the detector numbers. If Isolation Forest was cut, say the three deterministic detectors produced the rows.

**Statement 3 (about 3 minutes)**

1. Show `secagent agents` printing names and descriptions.
2. Run `secagent run --prepare samples/vulnerable-app --mode auto`. That one command calls `secagent prepare`, which copies the sample to `runs/<id>/workdir`, sets local git `user.name` and `user.email`, and commits, then starts the run on that copy. Do not pass the monorepo root or the in-tree sample path. Secagent refuses those because `git rev-parse --show-toplevel` is not the target, or because the target is the monorepo.
3. Expect a branch `secagent/<id>` inside that workdir only, `requests` and `lodash` and `openssl.version` moved to the pinned good versions, GPL package still flagged as a license issue even if it has no CVE, and `report.md` listing only CVEs that are in `state.json`. The monorepo working tree stays clean.
4. Read the opening sentence aloud: "Verification re-scanned the updated manifest pins against the local vulnerability cache. It did not rebuild the project, install dependencies, or compile OpenSSL."
5. If prompt mode was kept: run the failing fixture in `prompt` mode, answer `y`, and show the rollback line. If prompt mode was cut: run that fixture in `auto` and show the same rollback line.
6. Show `.github/workflows/ci.yml` as the trigger that runs the same program with the mock LLM.

## 10. Risks and mitigations

- **Schedule slip.** The 30 percent buffer is the planning number. If a phase finishes past its buffered budget, cut Isolation Forest first and prompt-mode approval second. Record the cut. Do not drop the phase-1 privilege notes, the evidence-beside-explanation layout, the cache-rescan sentence, or the language checkpoint.
- **NVD throttling.** Do not call NVD in the agent loop. OSV plus a committed cache. The fetch script sleeps and stores files under `modules/secagent/data/vuln-cache/`.
- **Local model quality.** Small prompts, temperature 0, schema retry, grounding filters, degraded router only after two failures and labeled in the report. Use a 7B model when RAM allows. Weak prose still sits next to the numeric evidence.
- **Hallucinated CVEs and versions.** Findings are struct copies from tool JSON. Remediation drops unknown versions. The report pass deletes ids absent from state.
- **Per-process network bytes.** Often need admin rights or packet capture, and the Windows and Linux mechanisms differ. Demo memory, CPU, and system interface counters first. Per-process data is connections plus CPU and memory. Missing fields stay empty rather than zero so a report does not claim "no traffic." The phase-1 notes file is the record of what actually worked.
- **Admin prompts on Windows.** The phase-1 exit check measures this on your machine. Interface byte counters and process memory for the current user are expected to work without elevation. If a counter fails, log the API error, leave the column blank, and continue with the rest. If system memory or interface bytes fail without admin, stop and report that before phase 2.
- **Cross-platform.** Shared CSV and agent logic. Collectors are separate files. CI does not depend on the Windows collector.
- **OneDrive locking.** If the build flakes, set the CMake build directory outside the synced folder.
- **curl on Windows.** Document one path: MSYS2 MinGW curl, or VS with vcpkg `curl`. Do not vendor a TLS stack. This pain is an input to the phase-2 language checkpoint.
- **Secagent in C takes longer than the buffer.** The checkpoint exists so a Python move can happen before phase 4, with metrics left in C.
- **Router loops.** Max 12 steps, policy prerequisites, and finish action. Repeated identical failures stop the run.
- **Accidental git damage.** Secagent refuses unless `git rev-parse --show-toplevel` equals the target path, the tree is clean, and the toplevel is not this monorepo. `secagent prepare` creates the fresh `runs/<id>/workdir` copy, sets git identity only inside that repo, and never runs `git config --global`. Upgrade then runs only in that copy, only on a new branch, only on allowlisted files. Rollback is `reset --hard` to the recorded parent SHA inside the copy, not a destructive clean of untracked files.
- **CVE facts going stale.** Cache files include the retrieval date. The README says to re-run the fetch script before a graded demo if the machine is online. The test asserts against the cache, not against today’s OSV. The report’s fixed sentence keeps the audience from treating a clean re-scan as a rebuilt artifact.
- **Demo overclaims a fix.** The fixed sentence and the spoken demo step state that verification is a cache re-scan of pins.

## 11. Stretch goals

Not scheduled. Pick up only after phase 6. Isolation Forest and prompt-mode approval land here if they were cut for schedule.

- macOS collector via `proc_pidinfo` and `getifaddrs`
- PDF export
- CycloneDX JSON written from the SBOM struct
- Optional webhook (Slack or email) that posts the report path; URL from the environment
- `--apply-install` to run pip or npm when those tools exist, still never building OpenSSL from source
- Linux eBPF or an inode-to-socket map for per-process bytes, off by default because it needs privileges
- Richer leak notes: slope annotation on the memory SVG, in addition to the evidence already printed beside the explanation
- NVD JSON cache join for CVSS when OSV omits a score
- Prompt-mode y/n if it was cut in phase 5
- Isolation Forest if it was cut in phase 3

The collector library API in phase 1 remains the C `init/start/stop` surface. A second language for the collector is not a stretch goal.

## 12. Confirmed decisions

1. Metrics, detectors, charts, and the shared LLM client are C11. Secagent is designed in C and is re-evaluated after phase 2. Phase 4 waits for your answer.
2. Custom description registry and LLM router, with a logged degraded sequence only after two router failures. A Python framework is in play only if the checkpoint says so and you agree.
3. Default LLM is local Ollama `qwen2.5:7b-instruct`; cloud is config-only.
4. CSV sessions, HTML plus Markdown, inline SVG. Detector evidence sits in the same block as the LLM explanation. No PDF and no database in the core.
5. Offline CVE cache for the demo; OSV when online; no live NVD calls.
6. Upgrade edits manifests on a local branch and does not install packages. Reports and the demo script say verification is a cache re-scan, not a rebuild.
7. Approval default is sandbox auto-commit, no push and no merge. `prompt` asks before editing and is cuttable if the buffered schedule slips.
8. Sample stack is `requests`, a GPL Python package, `lodash`, `openssl.version`, optional log4j POM. Verify does not require JDK or a real OpenSSL build.
9. Windows and Linux collectors in phase 1; macOS later. Phase 1 documents which Windows counters work without admin.
10. GitHub Actions is the CI trigger.
11. Interactive stdin `start` / `stop` is the statement 2 UX.
12. Planning figure is 17 working days (13 base plus 30 percent). Isolation Forest and prompt-mode approval are the cuts.
13. This file is the plan. Implementation starts only when you say "start phase 0".
14. Secagent runs only on a clean git root equal to the target path, never on this monorepo. `secagent prepare` creates `runs/<id>/workdir` and sets `user.name` and `user.email` with `git -C` only. `run --prepare` keeps the demo to one command.
15. Spike scale is `max(MAD, 1% of abs(window median), epsilon)`. A counter decrease writes a blank rate.
