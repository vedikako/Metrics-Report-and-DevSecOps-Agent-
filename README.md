# Metrics Report and DevSecOps Agent

Two independent tools in one repository.

**metricsctl** is a C11 program. It records CPU, memory, disk, and network counters, runs deterministic anomaly detectors, and writes a Markdown report plus a self-contained HTML page with SVG charts. Detector evidence stays in the report beside the explanation.

**secagent** is a Python 3.11+ package. It reads dependency manifests, looks up a local vulnerability cache, flags denied licenses, and can bump those pins on a sandbox git branch. A LangGraph router picks the next registered agent. Secagent does not link the C library. The two tools share `config/llm.json` and the prompt files under `shared/prompts/` when you point them at a model. Tests and the demos below use an in-process mock and do not call a model or the network.

`config/llm.json` and API keys must never be committed. The file is gitignored. Put keys in the environment, not in the repository.

Which Windows counters work without an administrator token is recorded in [docs/windows-counter-notes.md](docs/windows-counter-notes.md).

## Build and run

The project directory may sit under OneDrive. If file locking slows the build, put the CMake build directory outside the synced folder, for example `C:\build\incedo` on Windows or `$HOME/build/incedo` on Linux.

### Windows: MSYS2 UCRT64

1. Install [MSYS2](https://www.msys2.org/) and open the **UCRT64** shell.
2. Install the compiler, CMake, Ninja, and curl:

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-curl mingw-w64-ucrt-x86_64-pkgconf
```

3. Configure, build, and test. Keep `C:\msys64\ucrt64\bin` on `PATH` when you run the binaries so `libcurl-4.dll` loads.

```bash
cmake -S . -B /c/build/incedo -G Ninja
cmake --build /c/build/incedo
ctest --test-dir /c/build/incedo --output-on-failure
```

From PowerShell, the same tools work after prepending the UCRT64 bin directory:

```powershell
$env:Path = "C:\msys64\ucrt64\bin;" + $env:Path
cmake -S . -B C:\build\incedo -G Ninja
cmake --build C:\build\incedo
ctest --test-dir C:\build\incedo --output-on-failure
```

Visual Studio with the C++ workload and vcpkg is the other Windows path. Set `VCPKG_ROOT`, then from a Developer PowerShell:

```powershell
cmake -S . -B C:\build\incedo -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
cmake --build C:\build\incedo --config Release
ctest --test-dir C:\build\incedo -C Release --output-on-failure
```

`vcpkg.json` installs curl. cJSON is vendored under `third_party/cJSON`.

### Linux

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libcurl4-openssl-dev
cmake -S . -B "$HOME/build/incedo" -G Ninja
cmake --build "$HOME/build/incedo"
ctest --test-dir "$HOME/build/incedo" --output-on-failure
```

### Secagent (Python 3.11+)

From the repository root:

```powershell
python -m venv modules\secagent\.venv
.\modules\secagent\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e "modules/secagent[dev]"
```

```bash
python3.11 -m venv modules/secagent/.venv
source modules/secagent/.venv/bin/activate
python -m pip install --upgrade pip
pip install -e "modules/secagent[dev]"
```

The `[dev]` extra installs pytest. Run the tests with the mock provider. They do not open a network connection.

```powershell
$env:SECAGENT_LLM = "mock"
pytest
```

Run that from `modules/secagent`, or pass `modules/secagent/tests` from the repository root.

## Demos

Run these from the repository root with the secagent venv active. The metrics binary is the one you built above. `LLM_PROVIDER=mock` and `SECAGENT_LLM=mock` keep both tools on fixtures. Do not pass the monorepo root or `samples/vulnerable-app` as `--repo`. `run --prepare` copies the sample into `runs/<id>/workdir` and is the only tree secagent will branch.

### metricsctl replay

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

`sessions/replay-demo/report.md` has three anomalies, and the same three are in `report.html`:

- **A001** `leak` on process `mem_rss_bytes` (pid 4242). Evidence shows method, score, slope, and rise ratio beside the explanation.
- **A002** `spike` on system `net_rx_bps`. Evidence shows method, score, z, median, and scale beside the explanation.
- **A003** `error_burst` on `net_errors_drops`. Evidence shows method, score, window sum, and threshold beside the explanation.

`anomalies.json` has `method` and `score` filled before any explanation text. Isolation Forest is not in this build. Those three detectors produced the rows. `meta.json` records `source` `replay` and `input_file` `demo.csv`.

### secagent agents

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

### secagent run --prepare

```powershell
$env:SECAGENT_LLM = "mock"
secagent run --prepare samples/vulnerable-app --mode auto --mock-script modules/secagent/tests/fixtures/route_order_fix.jsonl
```

```bash
export SECAGENT_LLM=mock
secagent run --prepare samples/vulnerable-app --mode auto --mock-script modules/secagent/tests/fixtures/route_order_fix.jsonl
```

The command prints the full path of `runs/<id>/report.md`. That file starts with:

> Verification re-scanned the updated manifest pins against the local vulnerability cache. It did not rebuild the project, install dependencies, or compile OpenSSL.

Inside `runs/<id>/workdir` only, branch `secagent/<id>` exists. The pins move to the versions with the best evidence: `requests` 2.19.1 to 2.33.0, `lodash` 4.17.15 to 4.18.0, and `openssl.version` 1.0.1f to 3.5.10. `samples/vulnerable-app/good-versions.json` suggests 2.32.4 and 4.17.21, but the cache shows those leave CVEs open, so the report says why they were passed over. `gnureadline` stays on 8.1.2 and is still a **deny** for GPL-3.0. The report lists only CVE ids that are in `state.json`. The remediation section says `remaining CVEs: 11 proven fixed, 28 unknown (not proven fixed)`, `rolled back: false`, and `a human must review and merge`. The monorepo working tree is not the target, and this command does not push or merge.

The mock script is the happy-path order (sbom, vuln, license, remediate, upgrade, verify, report). The vulnerability lookup reads `modules/secagent/data/vuln-cache/` and does not call OSV. OpenSSL entries were retrieved from OSV on 2026-12-17 for upstream ranges that include 1.0.1f. That query does not return Heartbleed (CVE-2014-0160), so it was added by hand on 2026-12-19 from its OSV entry, with the fixed version 1.0.1g taken from the advisory text. `good-versions.json` points OpenSSL at 3.5.10, a long-term support release supported until April 2030, which has no cache file. The older 1.1.1 series has been out of public support since September 2023.

#### Proof for each CVE

Every CVE in the report gets a verdict and the evidence for it. The code decides these, never the model.

| Verdict | Meaning |
| --- | --- |
| `FIXED` | a fixed version is recorded and the new pin is at or past it |
| `STILL_OPEN` | the data shows the new pin is still affected, so the branch is rolled back |
| `UNKNOWN` | the data does not settle it, so treat it as not fixed |

Missing data is never treated as safe. 28 of the 29 OpenSSL CVEs are `UNKNOWN` because the cache records no fixed version for them. The exception is Heartbleed (CVE-2014-0160). The report also lists new versions that have no cache entry, because newer CVEs in them were not checked. The breaking change risk is judged from the version numbers only.

#### Checking what the AI says

Model-written text (the fix rationale and the run summary) is compared with the verdicts before it can appear in the report. Text that names a CVE or version outside the evidence, gives a wrong count of fixed CVEs, or claims a complete fix that is not proven is left out, and the report lists the reasons. The blocked text is kept in `state.json` under `ai_review`. The checks are text patterns. They catch common false claims, not every possible one, so the verdict table is the part to rely on.

To see a false claim blocked without a live model:

```powershell
$env:SECAGENT_LLM = "mock"
secagent run --prepare samples/vulnerable-app --mode auto --mock-script modules/secagent/tests/fixtures/route_false_claim.jsonl
```

```bash
export SECAGENT_LLM=mock
secagent run --prepare samples/vulnerable-app --mode auto --mock-script modules/secagent/tests/fixtures/route_false_claim.jsonl
```

#### Rollback

A copy whose test command exits 1 rolls the branch back. From the repository root, with the same mock setting:

```powershell
$env:SECAGENT_LLM = "mock"
secagent run --prepare tests/fixtures/repo-fail-tests --mode auto --mock-script modules/secagent/tests/fixtures/route_order_fix.jsonl
```

```bash
export SECAGENT_LLM=mock
secagent run --prepare tests/fixtures/repo-fail-tests --mode auto --mock-script modules/secagent/tests/fixtures/route_order_fix.jsonl
```

The report says the change was rolled back because tests failed, the original versions are restored, the vulnerabilities listed above are still present, and no branch needs merging. It lists those original CVE ids. It does not say `remaining CVEs: none` and it does not say a human must review and merge.

Prompt mode asks before the upgrade edits. Pass `--mode prompt` and answer `y` or `n`. `n` leaves the tree on the initial commit.

The step-by-step presenter script is [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md).

## Web UI

A local Flask page drives both tools. It listens on `127.0.0.1` only, with no option to listen elsewhere, so it needs no login. It answers only requests whose `Host` is `127.0.0.1:<port>` or `localhost:<port>`, and refuses any POST whose `Origin` is from another site, so other web pages cannot drive it. It starts only a fixed list of commands (`metricsctl replay`, `metricsctl analyze`, the interactive `metricsctl` live capture, `python -m secagent agents|run`, and a read-only `git diff` inside `runs/<id>/workdir`), always as argument lists and never through a shell. A command that runs too long is stopped together with every process it started, and the page says so. Only one live capture runs at a time. Uploads must be UTF-8 CSV with a header row and no NUL bytes, up to 20 MB, and a replay map must be a JSON object; the server picks their file names. It serves report files only from `sessions/` and `runs/`, and shows `report.html` in a sandboxed frame with scripts disabled. A plain-English overview is in [docs/PROJECT_EXPLAINED.md](docs/PROJECT_EXPLAINED.md) and on the page's **How it works** tab.

Install it into the same venv as secagent, after secagent:

```powershell
pip install -e "modules/webapp[dev]"
```

Build `metricsctl` first (see above). The app looks for it in `METRICSCTL`, then `build/`, `C:\build\incedo`, and `$HOME/build/incedo`. On Windows keep `C:\msys64\ucrt64\bin` on `PATH` so `libcurl-4.dll` loads.

Start it from the repository root.

Windows:

```powershell
$env:Path = "C:\msys64\ucrt64\bin;" + $env:Path
.\modules\secagent\.venv\Scripts\python.exe -m webapp
```

Use the full path to the venv's Python here. MSYS2 can have its own `python.exe`, and putting its folder first on `PATH` makes plain `python` run that one, even with the venv active. It then fails with `No module named webapp`.

Linux, with the venv active:

```bash
python -m webapp
```

It prints `webapp listening on 127.0.0.1:5000 only`. Then open http://127.0.0.1:5000. `--port N` picks another port.

- **Metrics:** **Run demo replay** writes a new `sessions/demo-*` folder and shows its three anomalies (A001 leak, A002 spike, A003 error burst), the evidence, and `report.html`. You can also upload a CSV with an optional replay map JSON. On Windows a live capture panel starts and stops the interactive `metricsctl` through stdin, with an optional process name or PID.
- **Secagent:** pick `vulnerable-app` or `repo-fail-tests`, mode `auto` or `prompt`, and the router: `route_order_fix.jsonl`, `route_order_fix_alt.jsonl`, `route_false_claim.jsonl`, or the configured LLM. The page shows the proof table, the AI claims that passed or were blocked, the step timeline from `state.json`, the branch diff, and the rendered `report.md`. `repo-fail-tests` shows the **rolled back** banner. In prompt mode an Approve / Reject button answers the y/n question.
- **Status:** the provider and model names, whether the configured endpoint answers, and a **Test LLM** button. It never shows API keys or other contents of `config/llm.json`.

## Models

Demos and tests stay on the mock provider. A live model is a config change.

Copy the example and leave the copy untracked:

```powershell
Copy-Item config\llm.json.example config\llm.json
```

```bash
cp config/llm.json.example config/llm.json
```

`config/llm.json.example` points at a local Ollama server: provider `openai_compat`, base URL `http://127.0.0.1:11434/v1`, model `qwen2.5:7b-instruct`. Start Ollama with that model, then unset `SECAGENT_LLM` and `LLM_PROVIDER`, or set both to `openai_compat`, so the tools stop using the mock. If `qwen2.5:7b-instruct` is too heavy, set `model` to `qwen2.5:3b-instruct` in the same file.

A cloud OpenAI-compatible API uses the same client. In `config/llm.json`, set `base_url` and `model` to that API. Put the key in the environment as `LLM_API_KEY`, not in a committed file. `LLM_BASE_URL` and `LLM_MODEL` override the file the same way. `config/llm.json` and API keys must never be committed.

For Gemini, use `base_url` `https://generativelanguage.googleapis.com/v1beta/openai` and a stable text model such as `gemini-3.5-flash-lite`. The Status panel's endpoint check sends no key, so it can say a cloud endpoint does not answer when it works. Use **Test LLM** instead.

To route secagent with the model, leave out `--mock-script`:

```powershell
secagent run --prepare samples/vulnerable-app --mode auto
```

Both tools keep going when a model call fails, so check that the model was used. In `report.md`, metricsctl writes `narrative unavailable` for a missing explanation, and secagent says the run used the degraded fixed-order fallback. `sessions/llm.jsonl` logs each call with its provider and model.

## Limits

Secagent reads dependency manifests only: `requirements.txt`, `package.json`, `openssl.version`, and `pom.xml`. `good-versions.json` is read-only. The upgrade agent changes version pins and nothing else. Verification re-scans those pins against the local vulnerability cache. It does not install packages, rebuild the project, or compile OpenSSL. The run commits on a sandbox branch inside the prepared copy. It does not push or merge. A human reviews that branch.

## Tests

```powershell
ctest --test-dir C:\build\incedo --output-on-failure
$env:SECAGENT_LLM = "mock"
pytest modules\secagent\tests
$env:METRICSCTL = "C:\build\incedo\metricsctl.exe"
pytest modules\webapp\tests
```

```bash
ctest --test-dir "$HOME/build/incedo" --output-on-failure
export SECAGENT_LLM=mock
pytest modules/secagent/tests
METRICSCTL="$HOME/build/incedo/metricsctl" pytest modules/webapp/tests
```

The web UI tests use Flask's test client and a temporary `sessions/` and `runs/`. They cover the command allowlist, the Host and Origin checks, upload size and content rules, path traversal, the report sandbox header, timeouts that kill a whole process tree, the single live capture, the Markdown renderer, the demo replay (three anomalies), and the secagent happy path, rollback, and prompt mode with the mock router. Tests that need `metricsctl` are skipped if it is not found, unless `WEBAPP_REQUIRE_METRICSCTL=1` is set.

GitHub Actions (`.github/workflows/ci.yml`) runs the same CTest suite and pytest on Ubuntu with `SECAGENT_LLM=mock`, then the replay demo and the prepared-sample demo, then, after the metrics job, the web UI tests against the metricsctl binary that job built (`METRICSCTL` points at it and a missing binary fails the job). It does not call OSV or a live model, and it does not run secagent against the monorepo checkout.
