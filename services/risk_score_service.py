"""Explainable package risk scoring built from existing scan findings."""

from typing import Any, Dict, Iterable, List, Optional


def _risk_level(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def calculate_package_risk_score(
    typosquatting_result: Dict[str, Any],
    dependency_confusion_result: Optional[Dict[str, Any]] = None,
    registry_metadata: Optional[Dict[str, Any]] = None,
    static_analysis_operations: Optional[Iterable[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Return a bounded score and evidence-based reasons for one package."""
    confusion = dependency_confusion_result or {}
    metadata = registry_metadata or {}
    status = typosquatting_result.get("status")
    is_suspicious = (
        status in ("Possible Typosquatting", "Confirmed Typosquatting")
        or confusion.get("status") == "Possible Dependency Confusion"
    )
    reasons: List[Dict[str, Any]] = []
    score = 0

    def add(points: int, signal: str, detail: str) -> None:
        nonlocal score
        score += points
        reasons.append({"signal": signal, "points": points, "detail": detail})

    if status == "Confirmed Typosquatting":
        add(30, "Typosquatting classification", "Existing detection classified the package as confirmed typosquatting.")
    elif status == "Possible Typosquatting":
        add(20, "Typosquatting classification", "Existing detection classified the package as possible typosquatting.")

    if status in ("Possible Typosquatting", "Confirmed Typosquatting"):
        distance = typosquatting_result.get("distance")
        if isinstance(distance, (int, float)) and distance > 0:
            points = 20 if distance == 1 else 12 if distance == 2 else 5
            add(points, "Name edit distance", f"Package name is {distance} edit(s) from the closest trusted-name candidate.")

        similarity = typosquatting_result.get("similarity")
        if isinstance(similarity, (int, float)):
            if similarity >= 0.9:
                add(15, "Package-name similarity", f"Name similarity is {round(similarity * 100)}%.")
            elif similarity >= 0.8:
                add(10, "Package-name similarity", f"Name similarity is {round(similarity * 100)}%.")
            elif similarity >= 0.7:
                add(5, "Package-name similarity", f"Name similarity is {round(similarity * 100)}%.")

    confusion_flags = confusion.get("risk_flags") or []
    if confusion.get("status") == "Possible Dependency Confusion":
        add(15, "Dependency-confusion classification", "Existing detection classified the package as a possible dependency-confusion risk.")
        for flag in list(dict.fromkeys(confusion_flags))[:3]:
            add(5, "Dependency-confusion indicator", str(flag))

    if is_suspicious:
        if metadata.get("verified") is True and metadata.get("exists") is False:
            add(10, "Registry verification", "The package was verified as absent from its public registry.")

        age_days = metadata.get("age_days")
        if isinstance(age_days, (int, float)) and age_days >= 0:
            if age_days <= 30:
                add(10, "Package age", f"Registry metadata shows the package is {int(age_days)} day(s) old.")
            elif age_days <= 180:
                add(5, "Package age", f"Registry metadata shows the package is {int(age_days)} day(s) old.")

        release_count = metadata.get("release_count")
        if isinstance(release_count, int) and release_count >= 0:
            if release_count <= 3:
                add(10, "Release history", f"Registry metadata shows only {release_count} release(s).")
            elif release_count <= 10:
                add(5, "Release history", f"Registry metadata shows only {release_count} release(s).")

        operations = list(static_analysis_operations or [])
        categories = list(dict.fromkeys(
            operation.get("category", "suspicious operation")
            for operation in operations
            if isinstance(operation, dict)
        ))
        for category in categories[:3]:
            add(
                5,
                "Static AST indicator",
                f"Workspace static analysis detected a {category} operation; this is scan-level evidence, not proof that this package caused it.",
            )

    score = min(100, max(0, int(score)))
    if not reasons:
        reasons.append({
            "signal": "No contributing indicators",
            "points": 0,
            "detail": "No available typosquatting, dependency-confusion, registry, or AST indicators increased the score.",
        })

    return {
        "risk_score": score,
        "risk_score_level": _risk_level(score),
        "risk_score_reasons": reasons,
        "risk_score_disclaimer": "This score prioritizes review and does not establish that a package is malicious.",
    }


def add_scores_to_analysis_results(
    typosquatting_results: List[Dict[str, Any]],
    dependency_confusion_results: List[Dict[str, Any]],
    packages: List[Dict[str, Any]],
    static_analysis_operations: Optional[Iterable[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Join existing scan findings by ecosystem and package name, then score them."""
    confusion_by_package = {
        (str(item.get("ecosystem") or "").lower(), str(item.get("package_name") or "").lower()): item
        for item in dependency_confusion_results
    }
    metadata_by_package = {
        (str(item.get("ecosystem") or "").lower(), str(item.get("name") or "").lower()): item.get("registry_metadata", {})
        for item in packages
    }

    for result in typosquatting_results:
        package_key = (
            str(result.get("ecosystem") or "").lower(),
            str(result.get("package") or "").lower(),
        )
        result.update(calculate_package_risk_score(
            result,
            dependency_confusion_result=confusion_by_package.get(package_key),
            registry_metadata=metadata_by_package.get(package_key),
            static_analysis_operations=static_analysis_operations,
        ))
    return typosquatting_results
