# Language checkpoint (after phase 2)

Metrics stays in C. Secagent is still the phase 0 stub in `modules/secagent/src/main.c`. This note is the input to the phase 4 language choice. Phase 3 is still metrics (replay, and Isolation Forest only if it is not cut) and can proceed while this is read. No secagent work should start until you answer it.

## What was slow or brittle in C

**JSON.** cJSON is vendored as two files and is the parser for config, the LLM client, and now `anomalies.json` and `summary.json`. Every object is a sequence of `cJSON_Add*` calls. `session.c` still writes `meta.json` with a hand-rolled `json_escape`, so the tree has two JSON writers. `json_util_validate` checks required keys and walks enum values; it does not know that `insights` must be an array, so `explain.c` checks that again. Model output needs a fence stripper before it will parse. The mock provider keys fixtures by the first line of the system prompt, which is why `shared/prompts/explain.txt` has to start with the token `explain` and why phase 0's retry test is `explain_retry.jsonl`. The 6 KB summary cap is a loop that deletes cJSON nodes and reprints. None of this is hard in isolation. It is a lot of code per field.

**HTTP and curl.** `vcpkg.json` depends on curl only. Configuring on this machine with the UCRT64 toolchain pulls Brotli, libidn2, libpsl, libssh2, nghttp2, nghttp3, ngtcp2, and zstd so the process can POST one chat-completions body. `llm_openai_compat.c` is a hand-written buffer, URL join, header list, and content extractor. `CURLOPT_CONNECTTIMEOUT` is the same 60 seconds as the whole call, which is the wait if Ollama is not listening and the connect does not fail fast. A normal PowerShell does not have `cmake` or `gcc` on `PATH`; the build that actually works is `C:\msys64\ucrt64\bin`. That showed up as soon as phase 0 was configured, and it is still the path for phase 2.

**SVG.** `chart_svg.c` calculates axes, tick labels, and polylines itself. Blank samples break the line by closing the polyline. Phase 2 added CPU, a second bandwidth series, and anomaly bands in that same coordinate math. A 3 KB/s idle trace and a 60 MB/s download share one y-axis only because the scale is data-driven. There is no layout library to fix a colliding label.

**Windows headers.** `collector_windows.c` includes `winsock2.h` before `windows.h`, and `WIN32_LEAN_AND_MEAN` plus `_WIN32_WINNT=0x0601` are repeated in the collector, the CLI, the session, and the CMake target. Disk bytes go through PDH and need a primed query, so the first disk sample is blank. Interface bytes and TCP established are separate IP Helper calls. The interactive CLI cannot block in `fgets` on a console: Ctrl+C and the sampler share the process, so `cli.c` has its own `ReadConsoleInput` and `PeekNamedPipe` loops.

**Tests.** Each test is its own executable. `test_csv_roundtrip`, `test_rate_wrap`, and `test_proc_parse` compile single `.c` files instead of linking `metrics_core`, so a new include in those files breaks that target's link line. `test_anomaly` has to link all of `metrics_core`, which now pulls curl, to run the mock explainer. ctest's working directory is `C:\build\incedo`, not the repo, so fixture paths are an argument from `CMAKE_CURRENT_SOURCE_DIR`. The assert harness is three macros; a detector failure is just a line number unless the test prints the anomaly list itself. The no-VLA rule is fine, and it makes every series a `malloc` or a fixed array, which is most of the length of `anomaly.c`.

The detectors themselves were the straightforward part. Median, MAD, the leak checks, and merging a 27-sample plateau into one event are ordinary C. The brittle work was the JSON around them, the curl client they call, and the SVG they are drawn on.

## If secagent stays in C

Phases 4 through 6 are the registry, the policy checks, `state.json`, seven agents, manifest parsers, the OSV client, git via `CreateProcessW` / `posix_spawn`, and CI. The plan's base for that stretch is 6.5 days (3.0 + 2.5 + 1.0), about 8.5 with the 30 percent buffer.

The C LLM client and cJSON would be reused. They do not remove the work that was slow here. Secagent's state file, manifest edits, and git refusal checks are the same kind of JSON and process code, with more of it, and a mistake in the git root check is worse than a bad chart label. I would add about 40 percent to the buffered figure for that friction and call the remaining C work about **12 working days**, with the slip on manifest rewriting and the git safety checks rather than on the router prompt. The current target is still the stub that prints `secagent stub (phase 0)`.

## If secagent moves to Python

**Framework: LangGraph.** The orchestrator is a state loop: one router node, then a node per registered agent, with conditional edges for the policy rules (vuln and license need an SBOM, upgrade needs a plan and approval, two bad routes fall through to the logged degraded order). That is a small graph, not an open-ended crew. CrewAI fights the "only call a registered name" rule. The OpenAI Agents SDK and Google ADK assume their own model APIs; this repo's provider switch is one `base_url`, `model`, and `api_key` so Ollama and a cloud endpoint stay the same client.

**What stays in the C library.** The collector, CSV store, detectors, SVG reports, and the C LLM client used by `explain.c` stay. `metricsctl` keeps linking `shared` (config, cJSON, curl, the JSONL log). Secagent should not link that library. It reads the same `config/llm.json` fields and uses `httpx` or `urllib`. The mock can keep reading fixture files keyed by prompt name. Metrics does not move.

**Sample repo and CI.** `samples/vulnerable-app` stays data: `requirements.txt`, `package.json`, `openssl.version`, the optional POM, and `good-versions.json`, plus a tiny check verify can run. That check can stay a small C test or become a Python parse. It still must not build OpenSSL or need a JDK. `secagent prepare` becomes a Python function that copies the sample to `runs/<id>/workdir`, sets `user.name` and `user.email` with `git -C` only, and makes the first commit.

CI is not written yet (phase 6). The workflow in the plan would keep the Ubuntu CMake job and `ctest` for metrics, including the anomaly tests, with no live LLM and no OSV call. Add a Python step that installs LangGraph and httpx, runs pytest with `SECAGENT_LLM=mock` and the offline cache, and uploads `runs/**/report.md`. Drop the C `secagent` executable from that workflow once the package exists. Do not point a run at this monorepo.

## Recommendation

Move secagent to Python with LangGraph before phase 4. Leave metrics, the detectors, the charts, and the C LLM client in C.

Phase 3 can stay in this C tree. It is replay and, if you do not cut it, Isolation Forest. It does not need the language change.
