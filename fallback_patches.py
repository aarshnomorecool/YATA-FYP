from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from red_agent import VulnerabilityFinding


def generate_patch(target_root: Path, finding: VulnerabilityFinding):
    from blue_agent import (
        SQLInjectionPatchStrategy,
        HardcodedSecretPatchStrategy,
        CommandInjectionPatchStrategy,
        PathTraversalPatchStrategy,
        CrossSiteScriptingPatchStrategy,
        SSRFPatchStrategy,
        ServerSideTemplateInjectionPatchStrategy,
        OpenRedirectPatchStrategy,
        InsecureDeserializationPatchStrategy,
        PatchResult,
    )

    target_root = target_root.resolve()
    temp_root = Path(tempfile.mkdtemp(prefix="yata_patched_"))
    patched_root = temp_root / target_root.name
    shutil.copytree(
        target_root,
        patched_root,
        ignore=shutil.ignore_patterns(".yata", ".git", ".venv", "__pycache__")
    )

    if finding.vulnerability_type == "SQL Injection":
        strategy = SQLInjectionPatchStrategy()
    elif finding.vulnerability_type == "Hardcoded Secret":
        strategy = HardcodedSecretPatchStrategy()
    elif finding.vulnerability_type == "Command Injection":
        strategy = CommandInjectionPatchStrategy()
    elif finding.vulnerability_type == "Path Traversal":
        strategy = PathTraversalPatchStrategy()
    elif finding.vulnerability_type == "Cross-Site Scripting":
        strategy = CrossSiteScriptingPatchStrategy()
    elif finding.vulnerability_type == "SSRF":
        strategy = SSRFPatchStrategy()
    elif finding.vulnerability_type == "Server-Side Template Injection":
        strategy = ServerSideTemplateInjectionPatchStrategy()
    elif finding.vulnerability_type == "Open Redirect":
        strategy = OpenRedirectPatchStrategy()
    elif finding.vulnerability_type == "Insecure Deserialization":
        strategy = InsecureDeserializationPatchStrategy()
    else:
        raise ValueError(f"No patch strategy registered for {finding.vulnerability_type}")

    relative_file = Path(str(finding.metadata.get("relative_file", Path(finding.affected_file).name)))
    patched_copy_file = patched_root / relative_file
    original_source = patched_copy_file.read_text(encoding="utf-8")
    patched_source = strategy.apply_source(original_source, finding)
    patched_copy_file.write_text(patched_source, encoding="utf-8")

    changed_files = [str(relative_file)]
    changed_files.extend(strategy.apply_auxiliary_updates(patched_root, finding))

    mitigation, defense = strategy.fallback_guidance()
    patch_text = strategy.build_summary(original_source, patched_source)

    return PatchResult(
        patched_root=patched_root,
        patched_file=patched_copy_file,
        changed_files=changed_files,
        patch_text=patch_text,
        used_llm=False,
        mitigation_explanation=mitigation,
        defense_strategy=defense,
    )
