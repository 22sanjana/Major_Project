#!/usr/bin/env python3
"""
Safe Python AST Static Analyzer for SBOM-SECURE.
This script performs ZERO-EXECUTION static inspection of Python source files using standard library `ast`.
It NEVER executes any code.
"""

import sys
import os
import ast
import json

def analyze_python_file(file_path, display_name=None):
    if display_name is None:
        display_name = os.path.basename(file_path)

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            source = f.read()
    except Exception as e:
        return {
            "file": display_name,
            "error": str(e),
            "classes": [],
            "methods": [],
            "functions": [],
            "imports": [],
            "suspicious_operations": []
        }

    return analyze_python_source(source, display_name)

def analyze_python_source(source_code, display_name="source.py"):
    classes = []
    methods = []
    functions = []
    imports = []
    suspicious_ops = []

    try:
        tree = ast.parse(source_code)
    except SyntaxError as e:
        return {
            "file": display_name,
            "error": f"SyntaxError: {e}",
            "classes": [],
            "methods": [],
            "functions": [],
            "imports": [],
            "suspicious_operations": []
        }

    class CodeVisitor(ast.NodeVisitor):
        def __init__(self):
            self.current_class = None

        def visit_ClassDef(self, node):
            classes.append(node.name)
            prev_class = self.current_class
            self.current_class = node.name
            self.generic_visit(node)
            self.current_class = prev_class

        def visit_FunctionDef(self, node):
            if self.current_class:
                methods.append(f"{self.current_class}.{node.name}")
            else:
                functions.append(node.name)
            self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node):
            if self.current_class:
                methods.append(f"{self.current_class}.{node.name}")
            else:
                functions.append(node.name)
            self.generic_visit(node)

        def visit_Import(self, node):
            for alias in node.names:
                imports.append(alias.name)
                # Check suspicious modules
                if alias.name in ("subprocess", "pty", "commands"):
                    suspicious_ops.append({
                        "category": "subprocess",
                        "operation": f"import {alias.name}",
                        "file": display_name,
                        "line": getattr(node, "lineno", 0),
                        "snippet": f"Imported dangerous process execution module '{alias.name}'"
                    })
                elif alias.name in ("socket", "urllib", "urllib.request", "http.client", "requests", "aiohttp"):
                    suspicious_ops.append({
                        "category": "network_operations",
                        "operation": f"import {alias.name}",
                        "file": display_name,
                        "line": getattr(node, "lineno", 0),
                        "snippet": f"Imported network communication module '{alias.name}'"
                    })
            self.generic_visit(node)

        def visit_ImportFrom(self, node):
            mod = node.module or ""
            for alias in node.names:
                full_name = f"{mod}.{alias.name}" if mod else alias.name
                imports.append(full_name)
                if mod in ("subprocess", "os") and alias.name in ("system", "popen", "spawn", "exec", "call", "run", "Popen"):
                    suspicious_ops.append({
                        "category": "os_system" if "system" in alias.name or "os" in mod else "subprocess",
                        "operation": f"from {mod} import {alias.name}",
                        "file": display_name,
                        "line": getattr(node, "lineno", 0),
                        "snippet": f"Directly imported system execution primitive '{alias.name}' from '{mod}'"
                    })
            self.generic_visit(node)

        def visit_Call(self, node):
            # Check function call names
            call_name = ""
            if isinstance(node.func, ast.Name):
                call_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                value_repr = ""
                if isinstance(node.func.value, ast.Name):
                    value_repr = node.func.value.id
                elif isinstance(node.func.value, ast.Attribute):
                    value_repr = getattr(node.func.value.value, 'id', '') + '.' + node.func.value.attr
                call_name = f"{value_repr}.{node.func.attr}" if value_repr else node.func.attr

            lineno = getattr(node, "lineno", 0)

            # Detect suspicious operations:
            # 1. subprocess
            if any(call_name.startswith(p) for p in ("subprocess.", "Popen", "check_output")):
                suspicious_ops.append({
                    "category": "subprocess",
                    "operation": call_name,
                    "file": display_name,
                    "line": lineno,
                    "snippet": f"Process execution call: {call_name}()"
                })
            # 2. os.system
            elif call_name in ("os.system", "os.popen", "os.spawnl", "os.spawnv", "os.spawnlp", "os.spawnvp", "os.execv", "os.execl"):
                suspicious_ops.append({
                    "category": "os_system",
                    "operation": call_name,
                    "file": display_name,
                    "line": lineno,
                    "snippet": f"OS system command shell execution: {call_name}()"
                })
            # 3. dynamic execution
            elif call_name in ("eval", "exec", "__import__", "compile"):
                suspicious_ops.append({
                    "category": "dynamic_execution",
                    "operation": call_name,
                    "file": display_name,
                    "line": lineno,
                    "snippet": f"Dynamic code execution call: {call_name}()"
                })
            # 4. command execution
            elif any(call_name.startswith(p) for p in ("shutil.rmtree", "commands.", "pty.spawn")):
                suspicious_ops.append({
                    "category": "command_execution",
                    "operation": call_name,
                    "file": display_name,
                    "line": lineno,
                    "snippet": f"Command/destructive utility execution: {call_name}()"
                })
            # 5. network operations
            elif any(call_name.startswith(p) for p in ("requests.get", "requests.post", "urllib.request.urlopen", "socket.socket", "http.client")):
                suspicious_ops.append({
                    "category": "network_operations",
                    "operation": call_name,
                    "file": display_name,
                    "line": lineno,
                    "snippet": f"Outbound network request call: {call_name}()"
                })
            # 6. file operations
            elif call_name in ("open", "os.remove", "os.unlink", "os.chmod"):
                suspicious_ops.append({
                    "category": "file_operations",
                    "operation": call_name,
                    "file": display_name,
                    "line": lineno,
                    "snippet": f"File system manipulation call: {call_name}()"
                })

            self.generic_visit(node)

    visitor = CodeVisitor()
    visitor.visit(tree)

    return {
        "file": display_name,
        "classes": sorted(list(set(classes))),
        "methods": sorted(list(set(methods))),
        "functions": sorted(list(set(functions))),
        "imports": sorted(list(set(imports))),
        "suspicious_operations": suspicious_ops
    }

def scan_directory(directory_path):
    results = []
    for root, dirs, files in os.walk(directory_path):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('node_modules', '__pycache__', 'dist', 'build', '.git')]
        for file in files:
            if file.endswith('.py'):
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, directory_path).replace('\\', '/')
                res = analyze_python_file(full_path, rel_path)
                results.append(res)
    return results

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"error": "No directory or file specified"}))
        sys.exit(1)

    target = sys.argv[1]
    if os.path.isdir(target):
        output = scan_directory(target)
    elif os.path.isfile(target):
        output = [analyze_python_file(target)]
    else:
        output = []

    print(json.dumps(output))
