"""Supply-chain auditor for package.json, package-lock.json, and requirements.txt."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

_POPULAR_NPM = (
    "lodash",
    "express",
    "react",
    "axios",
    "chalk",
    "commander",
    "typescript",
    "webpack",
    "eslint",
    "prettier",
    "cross-env",
    "dotenv",
    "uuid",
    "moment",
    "zod",
)
_POPULAR_PYPI = (
    "requests",
    "urllib3",
    "numpy",
    "pandas",
    "fastapi",
    "flask",
    "django",
    "pydantic",
    "pytest",
    "boto3",
    "cryptography",
    "sqlalchemy",
    "httpx",
)
_DANGEROUS_HOOK_RE = re.compile(
    r"(curl\s+|wget\s+|powershell|cmd\s+/c|\beval\s*\(|atob\s*\(|base64|https?://|nc\s+-e|node\s+-e)",
    re.IGNORECASE,
)
_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(.*)$")


@dataclass(frozen=True)
class SecurityFinding:
    severity: str
    rule: str
    package: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class XRayReport:
    target: str
    ecosystem: str
    packages_inspected: int
    risk_score: float
    findings: list[SecurityFinding]

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "ecosystem": self.ecosystem,
            "packages_inspected": self.packages_inspected,
            "risk_score": self.risk_score,
            "findings": [f.to_dict() for f in self.findings],
        }


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + (0 if ca == cb else 1)))
        prev = curr
    return prev[-1]


def _check_typosquat(pkg: str, popular: tuple[str, ...]) -> str | None:
    low = pkg.lower().split("/")[-1]
    if low in popular:
        return None
    for pop in popular:
        d = _levenshtein(low, pop)
        if 1 <= d <= 2 and len(low) >= 4:
            return pop
    return None


def _score(findings: list[SecurityFinding]) -> float:
    weights = {"CRITICAL": 35.0, "HIGH": 22.0, "MEDIUM": 10.0, "LOW": 4.0}
    return round(min(100.0, sum(weights.get(f.severity, 5.0) for f in findings)), 1)


def _extract_npm_packages(data: dict) -> dict[str, dict]:
    pkgs: dict[str, dict] = {}
    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
        block = data.get(sec)
        if isinstance(block, dict):
            for name, spec in block.items():
                if isinstance(spec, str):
                    pkgs[name] = {"version": spec}
                elif isinstance(spec, dict):
                    pkgs[name] = spec
    lock_pkgs = data.get("packages")
    if isinstance(lock_pkgs, dict):
        for path_key, meta in lock_pkgs.items():
            if not path_key or not isinstance(meta, dict):
                continue
            name = meta.get("name") or path_key.split("node_modules/")[-1]
            if name:
                pkgs[name] = meta
    return pkgs


def audit_manifest(path: str | Path) -> XRayReport:
    """Audit package.json, package-lock.json, or requirements.txt for supply-chain risks."""
    target = Path(path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Manifest not found: {target}")
    raw_text = target.read_text(encoding="utf-8", errors="replace")
    findings: list[SecurityFinding] = []

    if target.name.endswith(".json"):
        data = json.loads(raw_text)
        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                cmd = scripts.get(hook)
                if isinstance(cmd, str):
                    sev = "CRITICAL" if _DANGEROUS_HOOK_RE.search(cmd) else "MEDIUM"
                    findings.append(
                        SecurityFinding(
                            sev,
                            "XRAY_HOOK",
                            data.get("name", "<root>"),
                            f"Lifecycle hook '{hook}' executes: {cmd[:80]}",
                        )
                    )

        pkgs = _extract_npm_packages(data)
        for name, meta in sorted(pkgs.items()):
            typo = _check_typosquat(name, _POPULAR_NPM)
            if typo:
                findings.append(
                    SecurityFinding("CRITICAL", "XRAY_TYPOSQUAT", name, f"Package '{name}' resembles popular npm package '{typo}'.")
                )
            ver = str(meta.get("version", ""))
            resolved = str(meta.get("resolved", ""))
            if ver in {"*", "latest"} or ver.startswith(("http://", "git+http://")):
                findings.append(
                    SecurityFinding("HIGH", "XRAY_UNPINNED", name, f"Unpinned or insecure version specifier '{ver}'.")
                )
            if resolved.startswith("http://") or (resolved and "registry.npmjs.org" not in resolved and "registry.yarnpkg.com" not in resolved):
                findings.append(
                    SecurityFinding("HIGH", "XRAY_CUSTOM_ORIGIN", name, f"Non-standard tarball origin: {resolved[:80]}")
                )
            if meta.get("hasInstallScript"):
                findings.append(
                    SecurityFinding("MEDIUM", "XRAY_INSTALL_SCRIPT", name, f"Lockfile marks '{name}' as having an install script.")
                )
        return XRayReport(str(target), "npm", len(pkgs), _score(findings), findings)

    # requirements.txt parsing
    count = 0
    for line in raw_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        count += 1
        if s.startswith(("http://", "git+http://")):
            findings.append(SecurityFinding("HIGH", "XRAY_INSECURE_URL", s[:40], f"Plaintext HTTP dependency URL: {s[:70]}"))
            continue
        m = _REQ_LINE_RE.match(s)
        if m:
            pkg, spec = m.group(1), m.group(2).strip()
            typo = _check_typosquat(pkg, _POPULAR_PYPI)
            if typo:
                findings.append(
                    SecurityFinding("CRITICAL", "XRAY_TYPOSQUAT", pkg, f"Package '{pkg}' resembles popular PyPI package '{typo}'.")
                )
            if not spec or ">=" in spec and "==" not in spec:
                findings.append(
                    SecurityFinding("LOW", "XRAY_UNPINNED", pkg, f"Unpinned requirement '{s}' — pin exact '==' hash/version in production.")
                )
    return XRayReport(str(target), "pypi", count, _score(findings), findings)


def diff_manifests(old_json: str | Path, new_json: str | Path) -> XRayReport:
    """Audit only newly added or modified packages between two npm manifests/lockfiles."""
    old_data = json.loads(Path(old_json).read_text(encoding="utf-8"))
    new_data = json.loads(Path(new_json).read_text(encoding="utf-8"))
    old_pkgs = _extract_npm_packages(old_data)
    new_pkgs = _extract_npm_packages(new_data)

    added = {k: v for k, v in new_pkgs.items() if k not in old_pkgs or old_pkgs[k].get("version") != v.get("version")}
    findings: list[SecurityFinding] = []
    for name, meta in sorted(added.items()):
        typo = _check_typosquat(name, _POPULAR_NPM)
        if typo:
            findings.append(SecurityFinding("CRITICAL", "XRAY_TYPOSQUAT", name, f"Newly added '{name}' resembles '{typo}'."))
        if meta.get("hasInstallScript"):
            findings.append(SecurityFinding("HIGH", "XRAY_INSTALL_SCRIPT", name, f"Newly added '{name}' runs an install script."))
    return XRayReport(str(new_json), "npm-diff", len(added), _score(findings), findings)
