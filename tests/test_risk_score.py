from io import BytesIO
import unittest
from unittest.mock import patch

import app as flask_backend
from services.risk_score_service import (
    _risk_level,
    add_scores_to_analysis_results,
    calculate_package_risk_score,
)


class RiskScoreTests(unittest.TestCase):
    def test_score_levels_follow_required_ranges(self):
        expected = {
            0: "Low",
            29: "Low",
            30: "Medium",
            59: "Medium",
            60: "High",
            79: "High",
            80: "Critical",
            100: "Critical",
        }
        for score, level in expected.items():
            with self.subTest(score=score):
                self.assertEqual(_risk_level(score), level)

    def test_typosquatting_distance_and_similarity_contribute(self):
        score = calculate_package_risk_score({
            "status": "Possible Typosquatting",
            "distance": 1,
            "similarity": 0.95,
        })

        self.assertEqual(score["risk_score"], 55)
        self.assertEqual(score["risk_score_level"], "Medium")
        self.assertEqual(
            [reason["points"] for reason in score["risk_score_reasons"]],
            [20, 20, 15],
        )

    def test_missing_metadata_does_not_increase_score(self):
        finding = {
            "status": "Possible Typosquatting",
            "distance": 1,
            "similarity": 0.95,
        }
        without_metadata = calculate_package_risk_score(finding)
        unavailable_metadata = calculate_package_risk_score(
            finding,
            registry_metadata={
                "exists": False,
                "verified": False,
                "age_days": None,
                "release_count": None,
            },
        )

        self.assertEqual(without_metadata["risk_score"], 55)
        self.assertEqual(unavailable_metadata["risk_score"], 55)

    def test_available_registry_history_and_ast_are_included_and_capped(self):
        score = calculate_package_risk_score(
            {
                "status": "Possible Typosquatting",
                "distance": 1,
                "similarity": 0.95,
            },
            dependency_confusion_result={
                "status": "Possible Dependency Confusion",
                "risk_flags": ["abnormal version", "internal namespace"],
            },
            registry_metadata={
                "verified": True,
                "exists": False,
                "age_days": 10,
                "release_count": 2,
            },
            static_analysis_operations=[{"category": "subprocess"}],
        )

        self.assertEqual(score["risk_score"], 100)
        self.assertEqual(score["risk_score_level"], "Critical")
        signals = [reason["signal"] for reason in score["risk_score_reasons"]]
        self.assertIn("Dependency-confusion indicator", signals)
        self.assertIn("Package age", signals)
        self.assertIn("Release history", signals)
        self.assertIn("Static AST indicator", signals)
        self.assertIn("does not establish", score["risk_score_disclaimer"])

    def test_analysis_integration_joins_existing_findings_by_ecosystem_and_name(self):
        typosquatting = [
            {
                "package": "typo-lib",
                "ecosystem": "npm",
                "status": "Possible Typosquatting",
                "distance": 1,
                "similarity": 0.9,
            },
            {
                "package": "normal-lib",
                "ecosystem": "pypi",
                "status": "Clean",
            },
        ]
        confusion = [
            {
                "package_name": "TYPO-LIB",
                "ecosystem": "npm",
                "status": "Possible Dependency Confusion",
                "risk_flags": ["unusual version"],
            },
        ]
        packages = [
            {
                "name": "typo-lib",
                "ecosystem": "npm",
                "registry_metadata": {
                    "verified": True,
                    "exists": True,
                    "age_days": 12,
                    "release_count": 2,
                },
            },
            {
                "name": "normal-lib",
                "ecosystem": "pypi",
                "registry_metadata": {"verified": False},
            },
        ]

        results = add_scores_to_analysis_results(
            typosquatting,
            confusion,
            packages,
            [{"category": "network_operations"}],
        )

        self.assertEqual(results[0]["risk_score"], 100)
        self.assertEqual(results[0]["risk_score_level"], "Critical")
        self.assertTrue(any(
            reason["signal"] == "Dependency-confusion classification"
            for reason in results[0]["risk_score_reasons"]
        ))
        self.assertEqual(results[1]["risk_score"], 0)
        self.assertEqual(results[1]["risk_score_level"], "Low")

    def test_flask_scan_api_returns_scores_without_changing_sbom_shape(self):
        class TestAnalyses:
            def insert_one(self, _document):
                class Result:
                    inserted_id = "test-scan-id"
                return Result()

        class TestDatabase:
            analyses = TestAnalyses()

        registry_metadata = {
            "exists": True,
            "verified": True,
            "name": "requestss",
            "latest_version": "1.0.0",
            "age_days": 10,
            "release_count": 2,
        }
        client = flask_backend.create_app().test_client()
        with patch.object(flask_backend, "db", TestDatabase()), patch.object(
            flask_backend.RegistryService,
            "fetch_package_metadata",
            return_value=registry_metadata,
        ):
            response = client.post(
                "/api/v2/scan",
                data={"file": (BytesIO(b"requestss==1.0.0\n"), "requirements.txt")},
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 201)
        payload = response.get_json()["data"]
        result = payload["typosquatting"]["results"][0]
        self.assertEqual(result["risk_score"], 70)
        self.assertEqual(result["risk_score_level"], "High")
        self.assertTrue(result["risk_score_reasons"])
        self.assertEqual(payload["sbom"]["specVersion"], "1.6")
        self.assertEqual(payload["id"], "test-scan-id")


if __name__ == "__main__":
    unittest.main()
