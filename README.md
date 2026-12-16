# Metrics Report and DevSecOps Agent

Portable C11 monorepo for system metrics reporting and a DevSecOps agent. Shared code lives in `shared/`. Phase 0 provides the CMake skeleton, config loader, JSONL logger, and LLM client.

Copy `config/llm.json.example` to `config/llm.json` before a live model run. `config/llm.json` is gitignored. Environment variables `LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_MODEL`, and `LLM_API_KEY` override the file. The default provider talks to an OpenAI-compatible endpoint (Ollama at `http://127.0.0.1:11434/v1`, model `qwen2.5:7b-instruct`). Tests use the in-process `mock` provider and do not open network connections.

## Build

The project directory may sit under OneDrive. If file locking slows or breaks the build, put the CMake build directory outside the synced folder, for example `C:\build\incedo` on Windows or `$HOME/build/incedo` on Linux.

### Windows: MSYS2

1. Install [MSYS2](https://www.msys2.org/) and open the **UCRT64** shell.
2. Install the toolchain and libcurl:

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-curl mingw-w64-ucrt-x86_64-pkgconf
```

3. Configure, build, and test. Keep `C:\msys64\ucrt64\bin` on `PATH` when running the binaries so `libcurl-4.dll` can be loaded.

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

### Windows: Visual Studio and vcpkg

1. Install Visual Studio with the Desktop development with C++ workload, plus CMake.
2. Bootstrap [vcpkg](https://github.com/microsoft/vcpkg) and set `VCPKG_ROOT`.
3. From a Developer PowerShell, configure with the vcpkg toolchain. The manifest in `vcpkg.json` installs `curl`.

```powershell
cmake -S . -B C:\build\incedo -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
cmake --build C:\build\incedo --config Release
ctest --test-dir C:\build\incedo -C Release --output-on-failure
```

### Linux

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libcurl4-openssl-dev
cmake -S . -B "$HOME/build/incedo" -G Ninja
cmake --build "$HOME/build/incedo"
ctest --test-dir "$HOME/build/incedo" --output-on-failure
```

A system package or vcpkg both satisfy libcurl. cJSON is vendored under `third_party/cJSON`.

## Secagent (Python 3.11+)

Phase 4 scan slice lives in `modules/secagent`. Create a local venv (gitignored) and install the package editable with pytest:

```powershell
cd modules\secagent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
$env:SECAGENT_LLM = "mock"
pytest -q
secagent agents
```

Prepare a sandbox copy of `samples/vulnerable-app`, then run with the mock router script:

```powershell
$env:SECAGENT_LLM = "mock"
$env:SECAGENT_MOCK_SCRIPT = "$PWD\tests\fixtures\route_order_sbom_vuln_license.jsonl"
secagent prepare --sample ..\..\samples\vulnerable-app --out ..\..\runs\demo\workdir
secagent run --repo ..\..\runs\demo\workdir --mode auto --run-dir ..\..\runs\demo
```

Do not point `--repo` at this monorepo or a dirty tree; the CLI refuses those. Details: `modules/secagent/README.md`.

## Replay demo

Run from the repository root so `config/metrics.json` and `shared/prompts/explain.txt` resolve. `LLM_PROVIDER=mock` keeps the explainer on the in-process fixture.

Windows:

```powershell
$env:LLM_PROVIDER = "mock"
C:\build\incedo\metricsctl.exe replay --csv modules\metrics\data\demo.csv --out sessions\replay-demo
```

Linux:

```bash
export LLM_PROVIDER=mock
"$HOME/build/incedo/metricsctl" replay --csv modules/metrics/data/demo.csv --out sessions/replay-demo
```

`sessions/replay-demo/report.html` shows exactly three anomalies: one `net_rx_bps` spike, one error burst, and one process-scope memory leak. Each block places the detector evidence beside the explanation. The directory also holds `samples.csv`, `meta.json` (`source` is `replay`, `input_file` is `demo.csv`), `anomalies.json`, `summary.json`, and `report.md`. Isolation Forest was cut; those three detectors produced the rows.

`metricsctl replay --csv <file> --map <map.json> --out <dir>` reads an external CSV. `config/replay-map.example.json` names each external header, the internal field, a unit (`bytes`, `bits`, or `count`), and a kind (`gauge`, `rate`, or `cumulative`). Cumulative columns use the same wrap-safe delta as live capture. A missing column stays blank.
