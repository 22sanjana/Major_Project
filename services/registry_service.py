"""
registry_service.py - Registry lookup and enrichment for PyPI and npm
"""

import requests
from datetime import datetime, timezone
from typing import Dict, List, Any

class RegistryService:
    def __init__(self):
        self._cache = {}

    def prefetch_metadata(self, package_names: List[str], registry_source: str, versions: Dict[str, str] = None):
        for name in package_names:
            self.fetch_package_metadata(name, registry_source)

    @staticmethod
    def _versions_by_name(packages: List[Dict[str, str]]) -> Dict[str, str]:
        return {p.get("name", ""): p.get("version", "") for p in packages}

    def fetch_package_metadata(self, name: str, ecosystem: str) -> Dict[str, Any]:
        key = f"{ecosystem}:{name.lower()}"
        if key in self._cache:
            return self._cache[key]

        data = {"exists": False, "verified": False, "name": name, "latest_version": None}
        try:
            if "python" in ecosystem.lower() or ecosystem.lower() == "pypi":
                resp = requests.get(f"https://pypi.org/pypi/{name}/json", timeout=3)
                if resp.status_code == 200:
                    j = resp.json()
                    info = j.get("info", {})
                    releases = j.get("releases", {})
                    release_dates = [
                        artifact.get("upload_time_iso_8601") or artifact.get("upload_time")
                        for artifacts in releases.values()
                        if isinstance(artifacts, list)
                        for artifact in artifacts
                        if isinstance(artifact, dict)
                        and (artifact.get("upload_time_iso_8601") or artifact.get("upload_time"))
                    ]
                    age_days = None
                    if release_dates:
                        parsed_dates = []
                        for release_date in release_dates:
                            if not isinstance(release_date, str):
                                continue
                            try:
                                parsed_dates.append(datetime.fromisoformat(release_date.replace("Z", "+00:00")))
                            except (TypeError, ValueError):
                                continue
                        if parsed_dates:
                            earliest = min(parsed_dates)
                            if earliest.tzinfo is None:
                                earliest = earliest.replace(tzinfo=timezone.utc)
                            age_days = max(0, (datetime.now(timezone.utc) - earliest).days)
                    data = {
                        "exists": True,
                        "verified": True,
                        "name": info.get("name", name),
                        "latest_version": info.get("version"),
                        "summary": info.get("summary", ""),
                        "author": info.get("author", ""),
                        "license": info.get("license", ""),
                        "repository": info.get("home_page", ""),
                        "release_count": len(releases),
                        "age_days": age_days,
                    }
                elif resp.status_code == 404:
                    data["verified"] = True
            else:
                resp = requests.get(f"https://registry.npmjs.org/{name}", timeout=3)
                if resp.status_code == 200:
                    j = resp.json()
                    dist_tags = j.get("dist-tags", {})
                    created = (j.get("time") or {}).get("created")
                    age_days = None
                    if isinstance(created, str):
                        try:
                            created_at = datetime.fromisoformat(created.replace("Z", "+00:00"))
                            if created_at.tzinfo is None:
                                created_at = created_at.replace(tzinfo=timezone.utc)
                            age_days = max(0, (datetime.now(timezone.utc) - created_at).days)
                        except (TypeError, ValueError):
                            pass
                    data = {
                        "exists": True,
                        "verified": True,
                        "name": j.get("name", name),
                        "latest_version": dist_tags.get("latest"),
                        "summary": j.get("description", ""),
                        "author": (j.get("author") or {}).get("name", "") if isinstance(j.get("author"), dict) else "",
                        "license": j.get("license", ""),
                        "release_count": len(j.get("versions", {})),
                        "age_days": age_days,
                    }
                elif resp.status_code == 404:
                    data["verified"] = True
        except Exception:
            pass

        self._cache[key] = data
        return data

    def enrich_dependencies(self, dependencies: List[Dict[str, Any]], registry_source: str) -> List[Dict[str, Any]]:
        enriched = []
        for d in dependencies:
            item = dict(d)
            meta = self.fetch_package_metadata(item.get("name", ""), registry_source)
            item["registry_metadata"] = meta
            enriched.append(item)
        return enriched
