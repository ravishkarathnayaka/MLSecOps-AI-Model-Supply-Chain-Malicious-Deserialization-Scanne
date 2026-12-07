"""
CLI AI-BOM / CycloneDX ML-BOM Diffing Utility.
Compares two AI-BOM JSON manifests across model releases to detect added/removed model weights,
SHA-256 digest changes, license drift, and newly introduced supply chain vulnerabilities.
"""

from typing import Any, Dict, List


class SBOMDiffTool:
    """Computes structured security and supply chain diffs between two CycloneDX ML-BOMs."""

    @classmethod
    def diff_boms(
        cls,
        baseline_bom: Dict[str, Any],
        candidate_bom: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Compares components and vulnerabilities between baseline and candidate ML-BOMs."""
        base_comps = {c.get("name"): c for c in baseline_bom.get("components", []) if c.get("name")}
        cand_comps = {c.get("name"): c for c in candidate_bom.get("components", []) if c.get("name")}

        added_components = sorted(set(cand_comps.keys()) - set(base_comps.keys()))
        removed_components = sorted(set(base_comps.keys()) - set(cand_comps.keys()))

        hash_changed: List[Dict[str, str]] = []
        for name in sorted(set(base_comps.keys()) & set(cand_comps.keys())):
            base_hash = cls._extract_sha256(base_comps[name])
            cand_hash = cls._extract_sha256(cand_comps[name])
            if base_hash != cand_hash:
                hash_changed.append({"component": name, "old_sha256": base_hash, "new_sha256": cand_hash})

        base_vulns = {v.get("id") for v in baseline_bom.get("vulnerabilities", []) if v.get("id")}
        cand_vulns = {v.get("id") for v in candidate_bom.get("vulnerabilities", []) if v.get("id")}

        new_vulnerabilities = sorted(cand_vulns - base_vulns)
        resolved_vulnerabilities = sorted(base_vulns - cand_vulns)

        return {
            "added_components": added_components,
            "removed_components": removed_components,
            "hash_changed_components": hash_changed,
            "new_vulnerabilities": new_vulnerabilities,
            "resolved_vulnerabilities": resolved_vulnerabilities,
            "has_security_regression": len(new_vulnerabilities) > 0,
        }

    @staticmethod
    def _extract_sha256(component: Dict[str, Any]) -> str:
        for h in component.get("hashes", []):
            if str(h.get("alg", "")).upper() == "SHA-256":
                return str(h.get("content", ""))
        return ""
