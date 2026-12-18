"""
parser.py - Dependency file parser for SBOM-Secure
Extracts package names and versions from various dependency files
"""

import json
import re
import os
from typing import Dict, List, Union


PACKAGE_LINE_PATTERN = re.compile(
    r'^([a-zA-Z0-9_.\-]+)(?:\[[^\]]+\])?(?:(==|>=|<=|>|<|~=|!=)(.+))?$'
)


def _read_text_file(file_path: str) -> str:
    """Read a dependency file using common text encodings (including UTF-16)."""
    try:
        with open(file_path, "rb") as f:
            file_bytes = f.read()
    except IOError as e:
        print(f"Error reading {file_path}: {e}")
        return ""

    if not file_bytes:
        return ""

    if file_bytes.startswith(b"\xff\xfe") or file_bytes.startswith(b"\xfe\xff"):
        return file_bytes.decode("utf-16")

    if file_bytes.startswith(b"\xef\xbb\xbf"):
        return file_bytes.decode("utf-8-sig")

    sample = file_bytes[:200]
    if b"\x00" in sample:
        for encoding in ("utf-16-le", "utf-16-be"):
            try:
                return file_bytes.decode(encoding)
            except UnicodeDecodeError:
                continue

    for encoding in ("utf-8-sig", "utf-8"):
        try:
            return file_bytes.decode(encoding)
        except UnicodeDecodeError:
            continue

    return file_bytes.decode("utf-8", errors="ignore")


def parse_requirements_txt(file_path: str) -> List[Dict[str, str]]:
    """Parse a Python requirements.txt file and extract package names and versions."""
    packages = []
    content = _read_text_file(file_path)
    if not content.strip():
        return packages

    for line in content.splitlines():
        line = line.strip()

        if not line or line.startswith('#'):
            continue

        if line.startswith('-'):
            continue

        if line.startswith('git+'):
            match = re.search(r'egg=([a-zA-Z0-9_\-]+)', line)
            if match:
                packages.append({
                    "name": match.group(1),
                    "version": "git",
                    "ecosystem": "pypi",
                })
            continue

        package_spec = line.split(';')[0].strip()
        match = PACKAGE_LINE_PATTERN.match(package_spec)

        if match:
            package_name = match.group(1)
            version = match.group(3).strip() if match.group(3) else "Not Specified"
            packages.append({
                "name": package_name,
                "version": version,
                "ecosystem": "pypi",
            })

    return packages


def parse_package_json(file_path: str) -> Dict[str, List[Dict[str, str]]]:
    """Parse a Node.js package.json file and extract dependencies and devDependencies."""
    result: Dict[str, List[Dict[str, str]]] = {
        "dependencies": [],
        "devDependencies": [],
    }

    content = _read_text_file(file_path)
    if not content.strip():
        return result

    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        print(f"Error reading {file_path}: {e}")
        return result

    for section in ("dependencies", "devDependencies"):
        section_data = data.get(section, {})
        if not isinstance(section_data, dict):
            continue

        for package_name, version_spec in section_data.items():
            version = clean_npm_version(version_spec)
            result[section].append({
                "name": package_name,
                "version": version,
                "ecosystem": "npm",
            })

    return result


def parse_package_lock_json(file_path: str) -> Dict[str, List[Dict[str, str]]]:
    """Parse a Node.js package-lock.json file (lockfileVersion 1–3)."""
    result: Dict[str, List[Dict[str, str]]] = {
        "dependencies": [],
        "devDependencies": [],
    }

    content = _read_text_file(file_path)
    if not content.strip():
        return result

    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        print(f"Error reading {file_path}: {e}")
        return result

    if not isinstance(data, dict):
        return result

    packages = data.get("packages", {})
    if isinstance(packages, dict) and packages:
        return _parse_lockfile_packages(packages)

    dependencies = data.get("dependencies", {})
    if isinstance(dependencies, dict) and dependencies:
        result["dependencies"] = _flatten_lockfile_dependencies(dependencies)
        return result

    return result


def _parse_lockfile_packages(packages: Dict[str, object]) -> Dict[str, List[Dict[str, str]]]:
    result: Dict[str, List[Dict[str, str]]] = {
        "dependencies": [],
        "devDependencies": [],
    }
    seen = set()

    for package_path, meta in packages.items():
        if not isinstance(meta, dict):
            continue

        if package_path in ("", "."):
            continue

        package_name = _extract_package_name_from_path(package_path)
        version = meta.get("version")
        if not package_name or not isinstance(version, str):
            continue

        is_dev = bool(meta.get("dev") or meta.get("devOptional"))
        section = "devDependencies" if is_dev else "dependencies"
        key = (package_name.lower(), version, section)
        if key in seen:
            continue

        seen.add(key)
        result[section].append({
            "name": package_name,
            "version": version,
            "ecosystem": "npm",
        })

    return result


def _extract_package_name_from_path(package_path: str) -> Union[str, None]:
    parts = [part for part in package_path.replace("\\", "/").split("/") if part and part != "node_modules"]
    if not parts:
        return None

    if len(parts) >= 2 and parts[-2].startswith("@"):
        return f"{parts[-2]}/{parts[-1]}"

    return parts[-1]


def _flatten_lockfile_dependencies(
    dependencies: Dict[str, object],
    seen: Union[Dict[str, bool], None] = None,
) -> List[Dict[str, str]]:
    if seen is None:
        seen = {}

    packages: List[Dict[str, str]] = []

    for name, meta in dependencies.items():
        if not isinstance(meta, dict):
            continue

        version = meta.get("version", "Not Specified")
        if not isinstance(version, str):
            version = str(version)

        key = f"{name.lower()}@{version}"
        if key in seen:
            continue

        seen[key] = True
        packages.append({
            "name": name,
            "version": version,
            "ecosystem": "npm",
        })

        nested = meta.get("dependencies", {})
        if isinstance(nested, dict):
            packages.extend(_flatten_lockfile_dependencies(nested, seen))

    return packages


def clean_npm_version(version_spec: Union[str, None]) -> str:
    """Clean up npm version specifiers to extract the actual version."""
    if version_spec is None:
        return "Not Specified"

    if not isinstance(version_spec, str):
        return str(version_spec)

    if version_spec.startswith('git+') or version_spec.startswith('http'):
        return "git"

    version = re.sub(r'^[\^~><=]+', '', version_spec).strip()

    if ' || ' in version:
        version = version.split(' || ')[0].strip()

    return version if version else "Not Specified"


def parse_workspace(file_path: str) -> Dict[str, List[Dict[str, str]]]:
    """Main entry point for parsing workspace dependency files or ZIP extracts."""
    if os.path.isdir(file_path):
        return extract_packages_from_zip(file_path)

    filename = os.path.basename(file_path).lower()

    if filename == "requirements.txt":
        return {
            "dependencies": parse_requirements_txt(file_path),
            "devDependencies": [],
        }

    if filename == "package-lock.json":
        return parse_package_lock_json(file_path)

    if filename == "package.json":
        return parse_package_json(file_path)

    return {"dependencies": [], "devDependencies": []}


def extract_packages_from_zip(temp_dir: str) -> Dict[str, List[Dict[str, str]]]:
    """Recursively search for and parse dependency files in a directory."""
    dependencies: List[Dict[str, str]] = []
    dev_dependencies: List[Dict[str, str]] = []

    for root, dirs, files in os.walk(temp_dir):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('node_modules', '__pycache__')]

        for file in files:
            file_path = os.path.join(root, file)
            normalized_name = file.lower()

            if normalized_name == 'requirements.txt':
                dependencies.extend(parse_requirements_txt(file_path))
            elif normalized_name == 'package-lock.json':
                parsed = parse_package_lock_json(file_path)
                dependencies.extend(parsed.get("dependencies", []))
                dev_dependencies.extend(parsed.get("devDependencies", []))
            elif normalized_name == 'package.json':
                parsed = parse_package_json(file_path)
                dependencies.extend(parsed.get("dependencies", []))
                dev_dependencies.extend(parsed.get("devDependencies", []))

    return {
        "dependencies": _dedupe_packages(dependencies),
        "devDependencies": _dedupe_packages(dev_dependencies),
    }


def _dedupe_packages(packages: List[Dict[str, str]]) -> List[Dict[str, str]]:
    seen = set()
    unique_packages = []
    for pkg in packages:
        key = (pkg['name'].lower(), pkg['version'], pkg.get('ecosystem', ''))
        if key not in seen:
            seen.add(key)
            unique_packages.append(pkg)
    return unique_packages
