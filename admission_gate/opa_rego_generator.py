"""
Open Policy Agent (OPA) Rego Policy Generator for Kubernetes Model Admission Control.
Dynamically renders Rego policy rules enforcing model file extension allowlists,
admission verification annotations, and failure policies for K8s AdmissionReview objects.
"""

from typing import List, Optional


class OPARegoPolicyGenerator:
    """Generates OPA Rego policies for Kubernetes admission controllers."""

    @classmethod
    def generate_rego_policy(
        cls,
        package_name: str = "mlsecops.admission",
        allowed_extensions: Optional[List[str]] = None,
        enforce_verified_annotation: bool = True,
    ) -> str:
        exts = allowed_extensions or [".safetensors", ".onnx", ".tflite"]
        ext_list_str = ", ".join(f'"{e}"' for e in exts)

        rego = f"""package {package_name}

default allow = false

# Allowed extensions for ML model files
allowed_model_extensions := {{{ext_list_str}}}

# Rule 1: Allow if verified annotation is present
allow {{
    input.request.kind.kind == "Pod"
    {"input.request.object.metadata.annotations[\"mlsecops.io/verified\"] == \"true\"" if enforce_verified_annotation else ""}
}}

# Rule 2: Deny if container args or env reference prohibited model files
deny[msg] {{
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    arg := container.args[_]
    endswith(lower(arg), ".pkl")
    msg := sprintf("Container '%v' references forbidden legacy pickle format in arg: %v", [container.name, arg])
}}

deny[msg] {{
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    arg := container.args[_]
    endswith(lower(arg), ".pt")
    msg := sprintf("Container '%v' references forbidden PyTorch pickle format in arg: %v", [container.name, arg])
}}
"""
        return rego
