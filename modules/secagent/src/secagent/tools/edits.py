"""Allowlisted manifest pin edits. Paths must stay inside the workdir."""

from __future__ import annotations

import json
import re
from pathlib import Path

from secagent.git_safety import GitSafetyError
from secagent.tools.manifests import REQ_RE

ALLOWLIST = frozenset(
    {
        "requirements.txt",
        "package.json",
        "openssl.version",
        "pom.xml",
    }
)


def resolve_allowlisted(repo: Path, manifest: str) -> Path:
    if not manifest or manifest != Path(manifest).name or ".." in manifest:
        raise GitSafetyError(f"refusing manifest path {manifest!r}")
    if manifest not in ALLOWLIST:
        raise GitSafetyError(f"manifest not allowlisted: {manifest}")
    root = repo.resolve()
    path = (root / manifest).resolve()
    if not path.is_relative_to(root):
        raise GitSafetyError(f"edit escapes workdir: {path}")
    return path


def _newline(line: str) -> str:
    if line.endswith("\r\n"):
        return "\r\n"
    if line.endswith("\n"):
        return "\n"
    return ""


def bump_requirements(text: str, package: str, new_version: str) -> str:
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        match = REQ_RE.match(line.strip())
        if match and match.group(1).lower() == package.lower():
            out.append(f"{match.group(1)}=={new_version}{_newline(line)}")
        else:
            out.append(line)
    return "".join(out)


def bump_package_json(text: str, package: str, new_version: str) -> str:
    data = json.loads(text)
    deps = data.get("dependencies")
    if not isinstance(deps, dict):
        return text
    key = package if package in deps else None
    if key is None:
        for name in deps:
            if str(name).lower() == package.lower():
                key = name
                break
    if key is None:
        return text
    deps[key] = new_version
    data["dependencies"] = deps
    ending = "\n" if text.endswith("\n") else ""
    return json.dumps(data, indent=2) + ending


def bump_openssl(text: str, new_version: str) -> str:
    if text.endswith("\r\n"):
        ending = "\r\n"
    elif text.endswith("\n"):
        ending = "\n"
    else:
        ending = "\n"
    return new_version + ending


def bump_pom(text: str, package: str, new_version: str) -> str:
    if ":" in package:
        group, artifact = package.split(":", 1)
    else:
        group, artifact = "", package
    pattern = re.compile(r"<dependency>\s*.*?</dependency>", re.DOTALL)

    def repl(match: re.Match[str]) -> str:
        block = match.group(0)
        group_m = re.search(r"<groupId>([^<]*)</groupId>", block)
        art_m = re.search(r"<artifactId>([^<]*)</artifactId>", block)
        if not art_m or art_m.group(1) != artifact:
            return block
        if group and (not group_m or group_m.group(1) != group):
            return block
        return re.sub(
            r"(<version>)[^<]*(</version>)",
            rf"\g<1>{new_version}\2",
            block,
            count=1,
        )

    return pattern.sub(repl, text)


def apply_one(manifest: str, text: str, package: str, new_version: str) -> str:
    if manifest == "requirements.txt":
        return bump_requirements(text, package, new_version)
    if manifest == "package.json":
        return bump_package_json(text, package, new_version)
    if manifest == "openssl.version":
        if package.lower() != "openssl":
            return text
        return bump_openssl(text, new_version)
    if manifest == "pom.xml":
        return bump_pom(text, package, new_version)
    raise GitSafetyError(f"manifest not allowlisted: {manifest}")


def apply_actions(repo: Path, actions: list[dict]) -> list[str]:
    """Write pin bumps. Returns manifest filenames that changed."""
    grouped: dict[str, list[dict]] = {}
    order: list[str] = []
    for action in actions:
        manifest = str(action.get("manifest") or "")
        if manifest not in grouped:
            order.append(manifest)
            grouped[manifest] = []
        grouped[manifest].append(action)

    changed: list[str] = []
    for manifest in order:
        path = resolve_allowlisted(repo, manifest)
        if not path.is_file():
            raise GitSafetyError(f"manifest missing: {manifest}")
        original = path.read_text(encoding="utf-8")
        text = original
        for action in grouped[manifest]:
            text = apply_one(manifest, text, str(action["package"]), str(action["to"]))
        if text != original:
            path.write_bytes(text.encode("utf-8"))
            changed.append(manifest)
    return changed
