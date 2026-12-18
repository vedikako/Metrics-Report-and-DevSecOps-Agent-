# How this project works

This repository holds two separate tools and a small local web page that drives them. This page explains each part in plain English: what it does, what it does not do, and how to read its output.

## The two tools

**metricsctl** watches a computer and writes a report. It records how busy the processor is, how much memory is in use, and how much data moves over the disk and the network. It can also follow one program by name or process id. When it stops, it looks for unusual patterns in the numbers and writes two reports: a Markdown file and a web page with charts.

**secagent** checks a software project's third-party libraries. It reads the files that list those libraries and their versions, looks each version up in a local list of known security problems, flags licenses a company product should avoid, and can move the risky versions to safer ones on a separate git branch. A human then decides whether to keep that branch.

The two tools do not depend on each other. They share one settings file for the language model (`config/llm.json`) and the prompt texts under `shared/prompts/`.

## metricsctl, step by step

1. **Collect.** Every second it reads the operating system's counters. On Windows these come from the built-in performance counters. On Linux they come from `/proc`. It can also replay a CSV file recorded earlier, which is how the demo works.
2. **Store.** Each sample becomes a row in `samples.csv` inside a session folder under `sessions/`. A `meta.json` file records where the data came from and the units of each column.
3. **Detect.** Three simple, repeatable checks look for trouble (listed below). Each finding gets an id (A001, A002, ...), the method that found it, a score, and the numbers that justify it (the "evidence").
4. **Explain.** A language model writes a short explanation of each finding. The evidence numbers are always printed next to the explanation, so a reader can check the claim. With the offline **mock provider**, the explanation is fixed fixture text and is labelled "mock provider, not an LLM".
5. **Report.** `report.md` and `report.html` show a summary, charts, and each finding with its evidence and explanation.

The three checks:

- **leak**: memory that keeps climbing and never comes back down.
- **spike**: a sudden jump far above the usual level, for example in network traffic.
- **error burst**: many network errors or dropped packets in a short window.

The demo file `modules/metrics/data/demo.csv` is built so that exactly three findings appear: one leak, one network spike, and one error burst.

## secagent, step by step

secagent is a small team of "agents". Each agent has a name, a one-line description, and one job. A **router** reads the descriptions and the current state, then picks which agent runs next. The router is either a language model or, for demos and tests, a **mock script** that lists the decisions in order.

| Agent | What it does |
| --- | --- |
| sbom | lists every library and version found in the dependency files |
| vuln | looks those versions up in the local vulnerability cache |
| license | marks each license allow or deny (GPL-3.0 is a deny) |
| remediate | proposes the newer versions with the best evidence, using only versions the tools supply |
| upgrade | edits the version pins on a new git branch |
| verify | runs the project's test command and gives each known problem a verdict with evidence |
| report | writes `report.md` with what happened and what is left |

Rules that keep it safe:

- It never works on this repository. It first copies a sample project into `runs/<id>/workdir`, makes a fresh git repository there, and works only on that copy.
- It only changes version numbers in dependency files (`requirements.txt`, `package.json`, `openssl.version`, `pom.xml`). It does not install packages, rebuild anything, or compile OpenSSL.
- Every known problem gets a verdict with evidence. **Fixed** means a fixed version is on record and the new version is at or past it. **Still open** means the data shows the new version is affected. **Unknown** means the data does not settle it. Missing data never counts as fixed.
- It picks the version that the data shows fixes the most, even when the project's own list of good versions suggests a different one, and says why.
- Text written by a language model is checked against those verdicts. If it claims more than the evidence shows, it is left out and the report says why. These checks look for common wording, so they cannot catch every false claim.
- If the project's test command fails, verify **rolls back** the branch and the original versions stay in place.
- It never pushes or merges. A human reviews the branch.
- If the router fails twice in a row, the run switches to a fixed safe order and is marked **degraded**.
- In **prompt** mode, it stops before editing files and asks for approval. In **auto** mode it goes ahead.

## The web page

Start it with `python -m webapp` and open http://127.0.0.1:5000. It only listens on this computer.

- **Metrics** runs the demo replay, replays a CSV you upload (optionally with a column map), lists past sessions, and shows the report and a table of findings. On Windows it can also start and stop a live capture.
- **Secagent** lets you pick a sample project, a mode, and a router, then shows each step as it happens, the branch diff, and the final report. Banners call out a rolled-back or degraded run. In prompt mode an Approve / Reject button appears.
- **Status** (on the right) shows which language-model provider and model are configured, whether the model server answers, and a button to send it a tiny test prompt. It never shows API keys.

The web page only starts a fixed list of commands, never through a shell. Uploaded files are saved by the server with names it chooses, and it only serves report files from `sessions/` and `runs/`.

## Limits to keep in mind

- secagent reads dependency manifests only. It does not scan source code.
- Fixes are version bumps only.
- Verification is a re-scan of the pins against a local cache, not a rebuild or a package install.
- The vulnerability cache is a snapshot. It can go out of date.
- Explanations from the mock provider are fixture text and are labelled as such.
