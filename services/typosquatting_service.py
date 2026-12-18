"""
typosquatting_service.py - Typosquatting detection using Damerau-Levenshtein distance
"""

from typing import List, Dict, Any, Optional

def damerau_levenshtein_distance(s1: str, s2: str) -> int:
    """Calculates true Damerau-Levenshtein distance with insertions, deletions, substitutions, and transpositions."""
    s1 = s1.lower()
    s2 = s2.lower()
    len1 = len(s1)
    len2 = len(s2)

    if len1 == 0:
        return len2
    if len2 == 0:
        return len1
    if s1 == s2:
        return 0

    d = [[0] * (len2 + 1) for _ in range(len1 + 1)]

    for i in range(len1 + 1):
        d[i][0] = i
    for j in range(len2 + 1):
        d[0][j] = j

    for i in range(1, len1 + 1):
        for j in range(1, len2 + 1):
            cost = 0 if s1[i - 1] == s2[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,      # deletion
                d[i][j - 1] + 1,      # insertion
                d[i - 1][j - 1] + cost # substitution
            )
            # Transposition check
            if i > 1 and j > 1 and s1[i - 1] == s2[j - 2] and s1[i - 2] == s2[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)

    return d[len1][len2]


def length_based_threshold(name: str) -> int:
    length = len(name)
    if length <= 4:
        return 1
    if length <= 10:
        return 2
    return 3


POPULAR_PACKAGES = {
    'pypi': [
        'requests', 'flask', 'django', 'numpy', 'pandas', 'scipy', 'urllib3',
        'pytest', 'setuptools', 'pip', 'wheel', 'platformdirs', 'distlib',
        'iniconfig', 'click', 'jinja2', 'pydantic', 'cryptography', 'certifi',
        'idna', 'charset-normalizer', 'attrs', 'six', 'packaging'
    ],
    'npm': [
        'express', 'react', 'react-dom', 'lodash', 'axios', 'chalk', 'commander',
        'debug', 'moment', 'vue', 'angular', 'next', 'typescript', 'tslib',
        'vite', 'webpack', 'eslint', 'prettier', 'jest', 'dotenv'
    ]
}


def detect_typosquatting(
    dependencies: List[Dict[str, Any]],
    dev_dependencies: Optional[List[Dict[str, Any]]] = None,
    default_ecosystem: str = "pypi",
    registry_service: Any = None
) -> Dict[str, Any]:
    all_packages = list(dependencies) + list(dev_dependencies or [])
    results = []

    trusted = POPULAR_PACKAGES.get(default_ecosystem, POPULAR_PACKAGES['pypi'])

    for pkg in all_packages:
        name = pkg.get('name', '')
        version = pkg.get('version', '')
        ecosystem = pkg.get('ecosystem', default_ecosystem)
        reg_info = getattr(pkg, 'get', lambda k: None)('registry_metadata') or {}

        closest_name = None
        min_dist = float('inf')

        # Check exact
        is_exact = any(name.lower() == t.lower() for t in trusted)
        if is_exact:
            results.append({
                "package": name,
                "version": version,
                "ecosystem": ecosystem,
                "status": "Clean",
                "risk_level": "LOW",
                "distance": 0,
                "similarity": 1.0,
                "reason": f"Official verified {ecosystem} package."
            })
            continue

        for t in trusted:
            dist = damerau_levenshtein_distance(name, t)
            if dist < min_dist:
                min_dist = dist
                closest_name = t

        max_len = max(len(name), len(closest_name or ''))
        sim = max(0.0, 1.0 - (min_dist / max_len)) if max_len > 0 else 0.0

        if min_dist <= 2 and closest_name:
            results.append({
                "package": name,
                "version": version,
                "ecosystem": ecosystem,
                "status": "Possible Typosquatting",
                "risk_level": "HIGH" if min_dist == 1 else "MEDIUM",
                "closest_package": closest_name,
                "distance": min_dist,
                "similarity": round(sim, 2),
                "reason": f"Package name '{name}' is within Damerau-Levenshtein distance {min_dist} of trusted package '{closest_name}'."
            })
        else:
            results.append({
                "package": name,
                "version": version,
                "ecosystem": ecosystem,
                "status": "Clean",
                "risk_level": "LOW",
                "distance": min_dist if closest_name else None,
                "similarity": round(sim, 2) if closest_name else None,
                "reason": "No suspicious typosquatting detected."
            })

    summary = {
        "total_scanned": len(all_packages),
        "clean_count": sum(1 for r in results if r["status"] == "Clean"),
        "suspicious_count": sum(1 for r in results if "Typosquatting" in r["status"]),
        "confirmed_count": sum(1 for r in results if r["status"] == "Confirmed Typosquatting"),
        "unable_to_verify_count": sum(1 for r in results if r["status"] == "Unable to Verify"),
    }

    return {"summary": summary, "results": results}
