"""
artifact_service.py - Safe archive extraction and zero-execution AST source inspection
"""

import os
import ast
import zipfile
from typing import List, Dict, Any

class SafeArchiveExtractor:
    @staticmethod
    def extract_zip(file_path: str, target_dir: str):
        with zipfile.ZipFile(file_path, 'r') as zf:
            for member in zf.infolist():
                filename = member.filename
                # Path traversal check
                if ".." in filename or filename.startswith("/") or filename.startswith("\\"):
                    raise ValueError(f"Dangerous path traversal detected: {filename}")

                dest = os.path.abspath(os.path.join(target_dir, filename))
                if not dest.startswith(os.path.abspath(target_dir)):
                    raise ValueError(f"Path traversal detected: {filename}")

                zf.extract(member, target_dir)

def analyze_python_ast(file_path: str) -> Dict[str, Any]:
    """Safe zero-execution static analysis with AST."""
    classes = []
    methods = []
    functions = []
    imports = []
    suspicious = []

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            tree = ast.parse(f.read())

        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                classes.append(node.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append(node.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
                    if alias.name in ("subprocess", "pty", "commands"):
                        suspicious.append({"category": "subprocess", "operation": f"import {alias.name}"})
            elif isinstance(node, ast.ImportFrom):
                imports.append(node.module or "")
            elif isinstance(node, ast.Call):
                name = ""
                if isinstance(node.func, ast.Name):
                    name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    name = getattr(node.func.value, 'id', '') + '.' + node.func.attr
                if "system" in name or "subprocess" in name or "eval" in name or "exec" in name:
                    suspicious.append({"category": "execution", "operation": name})
    except Exception:
        pass

    return {
        "classes": sorted(list(set(classes))),
        "methods": methods,
        "functions": sorted(list(set(functions))),
        "imports": sorted(list(set(imports))),
        "suspicious_operations": suspicious
    }
