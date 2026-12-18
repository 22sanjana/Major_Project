from flask import Blueprint, request, jsonify

dependency_blueprint = Blueprint('dependency_blueprint', __name__)

@dependency_blueprint.route('/upload', methods=['POST'])
def upload_dependencies():
    return jsonify({"status": "success", "message": "Uploaded"}), 200

@dependency_blueprint.route('/dependencies/upload', methods=['POST'])
def upload_deps_alias():
    return jsonify({"status": "success", "message": "Uploaded"}), 200

@dependency_blueprint.route('/analyses', methods=['GET'])
def list_analyses():
    return jsonify([]), 200

@dependency_blueprint.route('/history', methods=['GET'])
def list_history():
    return jsonify([]), 200
