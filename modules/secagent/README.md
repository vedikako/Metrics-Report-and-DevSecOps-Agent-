# Secagent (Phase 4 scan slice)

Python 3.11+ package. Inventories manifests, looks up cached CVEs, checks licenses, and writes a report. A LangGraph router chooses the next registered agent; agents never edge to each other.

## Windows install

From this directory (`modules/secagent`):

```powershell
cd modules\secagent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

Run tests (offline, mock LLM):

```powershell
$env:SECAGENT_LLM = "mock"
pytest -q
```

List agents:

```powershell
secagent agents
```

Prepare a sandbox copy of the sample, then scan it:

```powershell
$env:SECAGENT_LLM = "mock"
$env:SECAGENT_MOCK_SCRIPT = "$PWD\tests\fixtures\route_order_sbom_vuln_license.jsonl"
secagent prepare --sample ..\..\samples\vulnerable-app --out ..\..\runs\demo\workdir
secagent run --repo ..\..\runs\demo\workdir --mode auto --run-dir ..\..\runs\demo
```

Or one shot:

```powershell
secagent run --prepare ..\..\samples\vulnerable-app --mode auto
```

Environment overrides (same as metrics): `LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`. Tests and demos set `SECAGENT_LLM=mock` so no network or API key is required. OSV is off unless `config/policy.json` has `"osv_enabled": true` or you pass `--osv`.
