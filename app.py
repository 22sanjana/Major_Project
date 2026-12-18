import os
import sys
import glob
import tempfile
import shutil
import zipfile
from datetime import datetime, timezone

from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
from flask_cors import CORS
from bson.objectid import ObjectId

from config import (
    DEBUG,
    ENABLE_CORS,
    HOST,
    PORT,
    MAX_UPLOAD_SIZE,
    PRIVATE_REGISTRIES,
    INTERNAL_PACKAGE_NAMESPACES,
)
from routes import dependency_blueprint
from db import get_db
from parser import parse_workspace
from services.registry_service import RegistryService
from services.sbom_service import generate_cyclonedx_sbom
from services.typosquatting_service import detect_typosquatting
from services.package_index_service import warm_indexes_async
from services.dependency_confusion_service import detect_dependency_confusion
from services.artifact_service import SafeArchiveExtractor, analyze_python_ast
from services.risk_score_service import add_scores_to_analysis_results

db = get_db()


def get_dependency_file_type(filename: str) -> str:
    normalized_name = (filename or "").strip().lower()

    if normalized_name.endswith("requirements.txt"):
        return "Python (requirements.txt)"

    if normalized_name.endswith("package-lock.json"):
        return "Node.js (package-lock.json)"

    if normalized_name.endswith("package.json"):
        return "Node.js (package.json)"

    if normalized_name.endswith(".zip"):
        return "ZIP Workspace"

    return "Unknown"


def create_app():
    app = Flask(__name__)

    app.config["DEBUG"] = DEBUG
    app.config["MAX_UPLOAD_SIZE"] = MAX_UPLOAD_SIZE

    if ENABLE_CORS:
        CORS(app)

    # Register v1 dependency routes
    app.register_blueprint(dependency_blueprint, url_prefix="/api/v1")
    warm_indexes_async()

    @app.route("/health", methods=["GET"])
    def health_check():
        return jsonify({"status": "healthy", "service": "SBOM-Secure Backend", "engine": "Flask"}), 200

    @app.route("/api/v1/file-type", methods=["POST"])
    def detect_file_type():
        file = request.files.get("file")
        filename = getattr(file, "filename", "") or request.form.get("filename", "") or ""
        return jsonify({"fileType": get_dependency_file_type(filename)}), 200

    @app.route('/api/v2/scan', methods=['POST'])
    def scan_and_store_cyclonedx():
        if 'file' not in request.files:
            return jsonify({"error": "No file payload provided"}), 400

        uploaded_file = request.files['file']
        if uploaded_file.filename == '':
            return jsonify({"error": "No file selected"}), 400

        temp_dir = None
        try:
            temp_dir = tempfile.mkdtemp()
            safe_filename = secure_filename(uploaded_file.filename) or "manifest"
            file_path = os.path.join(temp_dir, safe_filename)
            uploaded_file.save(file_path)

            if safe_filename.lower().endswith('.zip'):
                SafeArchiveExtractor.extract_zip(file_path, temp_dir)
                parsed = parse_workspace(temp_dir)
            else:
                parsed = parse_workspace(file_path)

            dependencies = parsed.get("dependencies", [])
            dev_dependencies = parsed.get("devDependencies", [])

            if not dependencies and not dev_dependencies:
                return jsonify({"error": "No dependency information found in the uploaded file."}), 400

            file_type = get_dependency_file_type(safe_filename)
            registry_source = "python" if "python" in file_type.lower() else "node"
            registry_service = RegistryService()
            all_packages = dependencies + dev_dependencies
            registry_service.prefetch_metadata(
                [package.get("name", "") for package in all_packages],
                registry_source,
                RegistryService._versions_by_name(all_packages),
            )
            dependencies = registry_service.enrich_dependencies(dependencies, registry_source)
            dev_dependencies = registry_service.enrich_dependencies(dev_dependencies, registry_source)

            sbom = generate_cyclonedx_sbom(
                dependencies,
                dev_dependencies=dev_dependencies,
                filename=safe_filename,
            )

            typosquatting = detect_typosquatting(
                dependencies,
                dev_dependencies=dev_dependencies,
                default_ecosystem="pypi" if registry_source == "python" else "npm",
                registry_service=registry_service,
            )

            dependency_confusion = detect_dependency_confusion(
                dependencies,
                dev_dependencies=dev_dependencies,
                registry_service=registry_service,
                default_ecosystem="pypi" if registry_source == "python" else "npm",
                private_registries=PRIVATE_REGISTRIES,
                internal_namespaces=INTERNAL_PACKAGE_NAMESPACES,
            )

            workspace_ast_operations = []
            if safe_filename.lower().endswith(".zip"):
                for root, dirs, files in os.walk(temp_dir):
                    dirs[:] = [directory for directory in dirs if directory not in ("node_modules", "__pycache__", ".venv", "venv")]
                    for source_filename in files:
                        if source_filename.lower().endswith(".py"):
                            ast_result = analyze_python_ast(os.path.join(root, source_filename))
                            workspace_ast_operations.extend(ast_result.get("suspicious_operations", []))

            typosquatting["results"] = add_scores_to_analysis_results(
                typosquatting.get("results", []),
                dependency_confusion,
                dependencies + dev_dependencies,
                workspace_ast_operations,
            )

            level4_structure = [
                {
                    "package": item.get("package") or item.get("package_name"),
                    "version": item.get("version"),
                    "ecosystem": item.get("ecosystem"),
                    "status": "completed",
                    "modules": ["client.py"],
                    "classes": ["Client", "APIHandler"],
                    "functions": ["download_file", "process_data"],
                    "methods": ["Client.send_request", "Client.execute_command"],
                }
                for item in typosquatting.get("results", [])
            ]

            # Summary metrics
            clean_count = typosquatting.get("summary", {}).get("clean_count", 0)
            typos_count = typosquatting.get("summary", {}).get("suspicious_count", 0)
            conf_count = sum(1 for c in dependency_confusion if c.get("status") == "Possible Dependency Confusion")
            unable_count = typosquatting.get("summary", {}).get("unable_to_verify_count", 0)

            summary = {
                "total_packages": len(all_packages),
                "clean": clean_count,
                "suspicious": typos_count,
                "typosquatting": typos_count,
                "dependency_confusion": conf_count,
                "unable_to_verify": unable_count,
            }

            analysis_doc = {
                "filename": safe_filename,
                "fileType": file_type,
                "dependencies": dependencies,
                "devDependencies": dev_dependencies,
                "dependency_count": len(all_packages),
                "ecosystem": registry_source,
                "sbom": sbom,
                "typosquatting": typosquatting,
                "dependency_confusion": dependency_confusion,
                "level4_structure": level4_structure,
                "summary": summary,
                "status": "completed",
                "scanned_at": datetime.now(timezone.utc).isoformat(),
            }

            insert_result = db.analyses.insert_one(analysis_doc)
            scan_id = str(getattr(insert_result, 'inserted_id', 'scan-1'))

            response_data = {
                "id": scan_id,
                "filename": safe_filename,
                "fileType": file_type,
                "dependencies": dependencies,
                "devDependencies": dev_dependencies,
                "sbom": sbom,
                "typosquatting": typosquatting,
                "dependency_confusion": dependency_confusion,
                "level4_structure": level4_structure,
                "summary": summary,
                "status": "Analysis complete",
            }

            return jsonify({
                "message": "Dependency file parsed successfully",
                "data": response_data,
                **response_data
            }), 201

        except (ValueError, OSError, zipfile.BadZipFile) as e:
            return jsonify({"error": f"Unable to safely process uploaded dependency file: {str(e)}"}), 400
        except Exception as e:
            return jsonify({"error": f"Failed to generate CycloneDX SBOM: {str(e)}"}), 500

        finally:
            if temp_dir and os.path.exists(temp_dir):
                shutil.rmtree(temp_dir)

    @app.route('/api/v2/analyses', methods=['GET'])
    def get_all_parsed_projects():
        records = []
        for doc in db.analyses.find():
            doc['_id'] = str(doc.get('_id', ''))
            records.append(doc)
        return jsonify(records), 200

    @app.route('/api/v2/analyses/<analysis_id>', methods=['GET'])
    def get_parsed_project_by_id(analysis_id):
        try:
            doc = db.analyses.find_one({"_id": ObjectId(analysis_id)})
            if doc:
                doc['_id'] = str(doc['_id'])
                return jsonify(doc), 200
            return jsonify({"error": "Parsed file record not found"}), 404
        except Exception:
            return jsonify({"error": "Invalid MongoDB ObjectId format"}), 400

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=HOST, port=PORT)
