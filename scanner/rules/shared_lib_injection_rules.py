"""
Security rules detecting disguised native shared libraries (.so, .dll, .dylib, .pyd)
embedded or packaged inside machine learning model weight archives and folders.
"""

import os
from typing import List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


SHARED_LIBRARY_EXTENSIONS = {
    ".so": "Linux ELF Shared Object",
    ".dll": "Windows Dynamic Link Library",
    ".dylib": "macOS Mach-O Dynamic Library",
    ".pyd": "Python C-Extension Dynamic Library",
    ".node": "Node.js Native Addon Binary",
}


def scan_for_shared_libraries(file_paths_or_names: List[str], source_archive: str = "model.zip") -> List[Finding]:
    """Inspects file lists (e.g. from ZIP namelist or folder crawl) for unauthorized native binary extensions."""
    findings: List[Finding] = []
    for item in file_paths_or_names:
        clean_item = item.replace("\\", "/").strip()
        base_name = os.path.basename(clean_item)
        _, ext = os.path.splitext(base_name.lower())

        if ext in SHARED_LIBRARY_EXTENSIONS:
            desc = SHARED_LIBRARY_EXTENSIONS[ext]
            findings.append(
                Finding(
                    rule_id="NATIVE-SHARED-LIBRARY-INJECTION",
                    title=f"Native Shared Library ({ext}) Packaged in Model Artifact",
                    severity=RiskLevel.CRITICAL,
                    description=f"Unauthorized {desc} file '{clean_item}' detected in model package. Risk of native code execution.",
                    location=f"{source_archive}:{clean_item}",
                    category="native_code_injection",
                )
            )

    return findings
