# Lockfile X-Ray

**Live Interactive Website (24/7):** [https://subratsahu3.github.io/lockfile-xray/](https://subratsahu3.github.io/lockfile-xray/)

Supply-chain dependency, install-hook, and typosquatting auditor for `package.json`, `package-lock.json`, and `requirements.txt`.

## Features
- **Typosquatting Distance Check:** Flags packages within Levenshtein distance `1–2` of top npm/PyPI targets (`lodahs`, `axois`, `reqeusts`).
- **Lifecycle Hook Inspection:** Flags `preinstall`/`postinstall` commands containing `curl`, `wget`, `eval`, `base64`, or outbound URLs.
- **Lockfile PR Diff Mode:** Audits only newly added or bumped packages between two lockfile revisions.

## Quick Start

```bash
pip install -e .
lockfile-xray scan package-lock.json --fail-above 40
lockfile-xray diff old-lock.json new-lock.json --fail-above 20
```

## Run Tests

```bash
python -m pytest -v
```

## Author
Subrat Sahu ([@subratsahu3](https://github.com/subratsahu3)) — `subratsahu195@gmail.com`
