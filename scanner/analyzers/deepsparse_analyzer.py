"""
Security analyzer for Neural Magic DeepSparse sparsity recipes and quantized sparse graphs.
Audits pruning modifier configurations, verifies sparsity targets, detects dangerous
expression evaluations in modifier definitions, and validates sparse kernel safety.
"""

import re
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class DeepSparseAnalyzer:
    """Audits DeepSparse recipe modifiers and sparse model configurations."""

    DANGEROUS_RECIPE_KEYWORDS = [
        "eval(",
        "exec(",
        "__import__",
        "os.system",
        "subprocess",
        "lambda",
        "pickle.loads",
        "builtins",
    ]

    ALLOWED_MODIFIERS = {
        "ConstantPruningModifier",
        "GMAModifier",
        "GlobalMagnitudePruningModifier",
        "LearningRateFunctionModifier",
        "QuantizationModifier",
        "SetLearningRateModifier",
        "TrainableQuantizationModifier",
    }

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def analyze_recipe_text(self, recipe_text: str, source_name: str = "recipe.yaml") -> List[Finding]:
        """Scans DeepSparse modifier recipe YAML/markdown text for arbitrary code execution triggers."""
        findings: List[Finding] = []

        # 1. Scan for code execution keywords
        for kw in self.DANGEROUS_RECIPE_KEYWORDS:
            if kw in recipe_text:
                findings.append(
                    Finding(
                        rule_id="DEEPSPARSE-DANGEROUS-EVAL-KEYWORD",
                        title=f"Arbitrary Code Execution Pattern in DeepSparse Recipe: {kw}",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Recipe contains dangerous execution token '{kw}'. "
                            "DeepSparse recipes should only contain declarative hyperparameters."
                        ),
                        location=source_name,
                        category="arbitrary_code_execution",
                    )
                )

        # 2. Check for suspicious modifier class names
        modifier_matches = re.findall(r"-\s*!([A-Za-z0-9_]+)", recipe_text)
        for mod in modifier_matches:
            if mod not in self.ALLOWED_MODIFIERS and self.strict_mode:
                findings.append(
                    Finding(
                        rule_id="DEEPSPARSE-UNKNOWN-MODIFIER-CLASS",
                        title=f"Unknown DeepSparse Modifier Class: {mod}",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            f"Recipe references non-standard modifier '!{mod}'. "
                            "Custom modifiers may instantiate arbitrary Python classes upon YAML loading."
                        ),
                        location=source_name,
                        category="supply_chain_risk",
                    )
                )

        return findings

    def validate_sparsity_parameters(
        self,
        modifiers: List[Dict[str, Any]],
        source_name: str = "recipe.yaml",
    ) -> List[Finding]:
        """Verifies sparsity ratios are within mathematically valid bounds [0.0, 1.0]."""
        findings: List[Finding] = []

        for mod in modifiers:
            mod_type = mod.get("modifier_type", "unknown")
            sparsity = mod.get("sparsity", None)

            if sparsity is not None:
                if sparsity < 0.0 or sparsity >= 1.0:
                    findings.append(
                        Finding(
                            rule_id="DEEPSPARSE-INVALID-SPARSITY-RATIO",
                            title=f"Invalid Sparsity Target Ratio in Modifier: {sparsity}",
                            severity=RiskLevel.HIGH,
                            description=(
                                f"Modifier '{mod_type}' specifies invalid sparsity {sparsity}. "
                                "Sparsity target must be strictly in range [0.0, 1.0)."
                            ),
                            location=source_name,
                            category="adversarial_robustness",
                        )
                    )

        return findings
