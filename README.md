# Metrics Report and DevSecOps Agent

## Documentation

- [All project documentation (Google Drive)](https://drive.google.com/drive/folders/1I_c4wr1uB1VpBVfe-75b2YXryEVDP5B4)
- [How it works](docs/How-It-Works.pdf)
- [How it was built, and every decision](docs/Design-and-Decisions.pdf)
- [Video demo of the project](https://drive.google.com/drive/folders/1hLB3lIdii4t-TEieE3lnJPx6xC1_y2-h?usp=drive_link)


Two tools and a local web page that runs both:

- **metricsctl** records computer metrics, finds anomalies, and writes a report.
- **secagent** finds known vulnerabilities in a project's dependencies, upgrades them on a separate git branch, and proves what was fixed.

Run every command from the repository root.

## Windows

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

## Linux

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

