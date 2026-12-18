"""
dependency_confusion_service.py - Dependency confusion attack detection
"""

from typing import List, Dict, Any, Tuple

def detect_dependency_confusion(
    dependencies: List[Dict[str, Any]],
    dev_dependencies: List[Dict[str, Any]] = None,
    registry_service: Any = None,
    default_ecosystem: str = "pypi",
    private_registries: Tuple = (),
    internal_namespaces: Tuple = ()
) -> List[Dict[str, Any]]:
    all_packages = list(dependencies) + list(dev_dependencies or [])
    results = []

    for dep in all_packages:
        name = dep.get("name", "")
        version = dep.get("version", "0.0.0")
        ecosystem = dep.get("ecosystem", default_ecosystem)
        risk_flags = []
        evidence = []

        # Check version > 100 or >= 999
        import re
        m = re.match(r"^(\d+)", version)
        is_suspicious = False
        is_critical = False

        if m:
            major = int(m.group(1))
            if major >= 999:
                risk_flags.append("Extremely high major version number")
                evidence.append(f"Declared version {version} matches anomalous 900+ placeholder numbering.")
                is_critical = True
            elif major >= 100:
                risk_flags.append(f"Abnormally high major version ({major})")
                is_suspicious = True

        status = "Clean"
        risk_level = "LOW"

        if is_critical:
            status = "Possible Dependency Confusion"
            risk_level = "CRITICAL"
        elif is_suspicious:
            status = "Possible Dependency Confusion"
            risk_level = "HIGH"

        results.append({
            "package_name": name,
            "version": version,
            "ecosystem": ecosystem,
            "status": status,
            "risk_level": risk_level,
            "risk_flags": risk_flags,
            "evidence": evidence
        })

    return results
