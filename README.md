# Metrics Report and DevSecOps Agent

## Documentation

- [All project documentation (Google Drive)](https://drive.google.com/drive/folders/1I_c4wr1uB1VpBVfe-75b2YXryEVDP5B4)
- [How it works](docs/How-It-Works.pdf)
- [How it was built, and every decision](docs/Design-and-Decisions.pdf)
- [Video demo of the project](https://drive.google.com/drive/folders/1hLB3lIdii4t-TEieE3lnJPx6xC1_y2-h?usp=drive_link)


Two tools and a local web page that runs both:

- **metricsctl** records computer metrics, finds anomalies, and writes a report.
- **secagent** finds known vulnerabilities in a project's dependencies, upgrades them on a separate git branch, and proves what was fixed.

To start the app, go to [Run it on Windows](#run-it-on-windows) or [Run it on Linux](#run-it-on-linux).

## Architecture

The web page starts each tool as a separate program and shows the files it writes. The two tools do not depend on each other, and each also works from the command line. An AI model is optional: built-in mock answers replace it for offline demos.

```mermaid
flowchart TB
    user(["You, in a browser"]) --> web["Web app<br/>Python, Flask<br/>this computer only"]
    web -->|starts| metrics["metricsctl<br/>C11"]
    web -->|starts| agent["secagent<br/>Python, LangGraph"]
    sample[("Sample project<br/>and local CVE data")] --> agent
    os[("Windows or Linux counters<br/>or a CSV file")] --> metrics
    metrics <-->|explain the findings| llm["AI model<br/>Gemini, Ollama or mock"]
    agent <-->|choose the next agent| llm
    metrics --> sessions[("sessions/<br/>data and reports")]
    agent --> runs[("runs/<br/>project copy, state and report")]
    sessions -.->|shown on the page| web
    runs -.->|shown on the page| web
```

### How metricsctl works

```mermaid
flowchart LR
    collect["Collect<br/>CPU, memory, disk, network<br/>once a second"] --> store["Store<br/>samples.csv"]
    csv["Replay<br/>a CSV file"] --> store
    store --> detect{"Detect"}
    detect --> leak["Leak<br/>memory keeps climbing"]
    detect --> spike["Spike<br/>sudden jump"]
    detect --> burst["Error burst<br/>many network errors"]
    leak --> explain["Explain<br/>AI describes each finding"]
    spike --> explain
    burst --> explain
    explain --> report["Report<br/>report.html, report.md"]
```

Fixed rules find the anomalies, and the AI only describes them. If the AI does not answer, the report still lists every finding with its numbers.

### How secagent works

A router picks which agent runs next. The router is an AI model, or a fixed script in the demos. Every choice is checked against safety rules first, and every agent reports back to the router.

```mermaid
flowchart TB
    start(["Copy the project and start a new git repository"]) --> router{"Router<br/>picks the next agent"}
    router --> rules{"Allowed by<br/>the rules?"}
    rules -->|yes| agents["Run one agent"]
    agents -->|result saved| router
    rules -->|no| retry["Ask the router again"]
    retry -->|valid choice| agents
    retry -->|fails again| fixed["Run the agents<br/>in a fixed safe order"]
    router -->|done| finish(["Final report"])
    fixed --> finish
```

| Agent | Job |
| --- | --- |
| `sbom` | List the libraries and their versions |
| `vuln` | Look up known vulnerabilities (CVEs) |
| `license` | Flag licenses that the policy denies |
| `remediate` | Plan upgrades, using only versions found in the data |
| `upgrade` | Change the versions on a new git branch |
| `verify` | Run the project's test command, then check each CVE again |
| `report` | Write what was fixed and what was not |

This is the usual path of a fix, from plan to result:

```mermaid
flowchart LR
    plan["Upgrade plan"] --> mode{"Mode"}
    mode -->|auto| edit["Edit on a<br/>new branch"]
    mode -->|prompt| ask{"You approve?"}
    ask -->|yes| edit
    ask -->|no| none["Nothing changes"]
    edit --> check{"Tests pass and no CVE<br/>known to remain?"}
    check -->|no| undo["Undo the upgrade"]
    check -->|yes| verdict["Proof for each CVE<br/>fixed or unknown"]
    none --> report["Report"]
    undo --> report
    verdict --> report
```

- **Proof, not promises:** a CVE counts as fixed only if the data shows it. Otherwise it is marked unknown.
- **AI claims are checked:** text that contradicts the evidence is blocked from the report.
- **You stay in control:** secagent works on a copy, and never pushes or merges.

### Limits

Secagent reads dependency files, not source code, and only changes version numbers. It does not install or rebuild the project. Its CVE data is a saved snapshot, so it can be out of date.

### Folders

| Folder | Contents |
| --- | --- |
| `modules/metrics` | metricsctl: collecting, detecting and reporting |
| `modules/secagent` | secagent: router, agents, safety rules and CVE data |
| `modules/webapp` | The web page |
| `shared` | AI prompts, and C code for settings and AI calls |
| `config` | Detection limits, license policy and example AI settings |
| `samples` | The vulnerable sample project |
| `tests` | Tests for the C code, and sample data |
| `docs` | Documentation |

## Run it on Windows

Run every command from the repository root.

You need [Git](https://git-scm.com/), [Python 3.11+](https://www.python.org/) and [MSYS2](https://www.msys2.org/).

**1. Install the Python packages** (PowerShell):

```powershell
python -m venv modules\secagent\.venv
.\modules\secagent\.venv\Scripts\python.exe -m pip install -e modules/secagent -e modules/webapp
```

**2. Install the C compiler and libraries** (in the **MSYS2 UCRT64** window):

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-curl mingw-w64-ucrt-x86_64-pkgconf
```

**3. Build metricsctl** (PowerShell):

```powershell
$env:Path = "C:\msys64\ucrt64\bin;" + $env:Path
cmake -S . -B C:\build\incedo -G Ninja
cmake --build C:\build\incedo --target metricsctl
```

**4. Start the app** (PowerShell; in a new window, run both lines again):

```powershell
$env:Path = "C:\msys64\ucrt64\bin;" + $env:Path
.\modules\secagent\.venv\Scripts\python.exe -m webapp
```

## Run it on Linux

Run every command from the repository root.

You need Python 3.11+ (called `python3` below).

```bash
sudo apt-get update
sudo apt-get install -y git python3-venv build-essential cmake ninja-build libcurl4-openssl-dev
python3 -m venv modules/secagent/.venv
modules/secagent/.venv/bin/python -m pip install -e modules/secagent -e modules/webapp
cmake -S . -B build -G Ninja
cmake --build build --target metricsctl
modules/secagent/.venv/bin/python -m webapp
```

## Use it

Open http://127.0.0.1:5000 and follow the **Guide** tab. The demos work offline, with no API key. Press Ctrl+C in the terminal to stop the app.

## Use a real AI model (optional)

Copy the example settings, then set `base_url` and `model` in `config/llm.json`:

```powershell
Copy-Item config\llm.json.example config\llm.json
```

| Service | `base_url` | `model` |
| --- | --- | --- |
| Ollama on this computer (no key) | `http://127.0.0.1:11434/v1` | `qwen2.5:7b-instruct` |
| Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-3.5-flash-lite` |

For a cloud service, set the key in the same terminal before you start the app:

```powershell
$env:LLM_API_KEY = "your-key"
```

On Linux, use `cp` and `export LLM_API_KEY="your-key"`. Never commit `config/llm.json` or an API key.

