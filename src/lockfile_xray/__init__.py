"""Lockfile X-Ray: supply-chain dependency, install-hook, and typosquat auditor."""

from .auditor import SecurityFinding, XRayReport, audit_manifest, diff_manifests

__all__ = ["SecurityFinding", "XRayReport", "audit_manifest", "diff_manifests"]
__version__ = "0.1.0"
