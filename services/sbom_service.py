"""
sbom_service.py - CycloneDX 1.6 SBOM generator for Python and npm
"""

import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

def generate_cyclonedx_sbom(
    dependencies: List[Dict[str, Any]],
    dev_dependencies: Optional[List[Dict[str, Any]]] = None,
    filename: str = "project"
) -> Dict[str, Any]:
    all_packages = list(dependencies) + list(dev_dependencies or [])
    components = []
    dep_links = []

    for pkg in all_packages:
        name = pkg.get("name", "")
        version = pkg.get("version", "0.0.0")
        ecosystem = pkg.get("ecosystem", "pypi")
        purl = f"pkg:{ecosystem}/{name}@{version}"

        comp = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": purl,
            "description": f"Package component for {ecosystem}"
        }
        components.append(comp)
        dep_links.append({"ref": purl, "dependsOn": []})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "SBOM-SECURE", "name": "sbom-secure-generator", "version": "1.6.0"}],
            "component": {
                "type": "application",
                "name": filename,
                "version": "1.0.0"
            }
        },
        "components": components,
        "dependencies": dep_links
    }
