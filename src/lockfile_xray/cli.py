"""CLI for Lockfile X-Ray."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .auditor import audit_manifest, diff_manifests


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lockfile-xray", description="Supply-chain dependency & install-script auditor.")
    sub = parser.add_subparsers(dest="command")

    sc = sub.add_parser("scan", help="Scan package.json, package-lock.json, or requirements.txt.")
    sc.add_argument("manifest")
    sc.add_argument("--format", choices=("text", "json"), default="text")
    sc.add_argument("--fail-above", type=float, default=None)

    df = sub.add_parser("diff", help="Audit newly added packages between two lockfiles.")
    df.add_argument("old_manifest")
    df.add_argument("new_manifest")
    df.add_argument("--format", choices=("text", "json"), default="text")
    df.add_argument("--fail-above", type=float, default=None)

    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if not args.command:
        parser.print_help()
        return 0

    try:
        report = audit_manifest(args.manifest) if args.command == "scan" else diff_manifests(args.old_manifest, args.new_manifest)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"LOCKFILE-XRAY ({report.ecosystem}) :: {report.packages_inspected} pkg(s) | Risk: {report.risk_score}/100")
        for f in report.findings:
            print(f"  [{f.severity:<8}] {f.rule} ({f.package}) -> {f.message}")

    if args.fail_above is not None and report.risk_score > args.fail_above:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
