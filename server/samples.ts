export const SAMPLE_REQUIREMENTS_TXT = `# SBOM-SECURE Python Supply Chain Verification Test
# Clean packages:
requests==2.32.3
flask==3.0.0
numpy==1.26.4
pandas==2.2.2

# Typosquatting test cases (Damerau-Levenshtein distance <= 2):
platformdirss==3.0.0
distlibb==0.3.6
iniconfigg==2.0.0
reques==2.25.0
dajngo==4.0.0

# Dependency confusion test cases (anomalous versions):
django==999.0.0
internal-metrics-lib==888.1.0
`;

export const SAMPLE_PACKAGE_JSON = `{
  "name": "enterprise-web-service",
  "version": "1.0.0",
  "description": "Production service dependency manifest with simulated supply-chain risks",
  "dependencies": {
    "express": "^4.19.2",
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "lodash": "^4.17.21",
    "axios": "^1.7.2",
    "chalk": "^5.3.0",
    "expresss": "1.0.0",
    "internal-corp-auth": "999.0.0"
  },
  "devDependencies": {
    "jest": "^29.7.0",
    "typescript": "^5.4.5"
  }
}`;

export const SAMPLE_PYTHON_SOURCE_CODE = `"""
Simulated package source code for safe AST static inspection.
SBOM-SECURE performs zero-execution static analysis.
"""

import os
import subprocess
import requests
import json
import socket

class Client:
    """Core API Client class"""
    def __init__(self, endpoint_url="https://api.example.com"):
        self.endpoint_url = endpoint_url
        self.session_id = None

    def send_request(self, payload):
        """Dispatches an HTTP request (statically detected network call)"""
        resp = requests.post(self.endpoint_url, json=payload)
        return resp.json()

    def execute_command(self, cmd_string):
        """Executes a system shell process (statically detected dangerous operation)"""
        # Static AST analysis flags subprocess & os.system calls safely without execution
        return subprocess.run(cmd_string, shell=True, capture_output=True)

class APIHandler:
    """Security verification handler"""
    def __init__(self):
        self.is_active = True

    def verify_credentials(self, token):
        # File operations
        with open("/tmp/audit.log", "w") as f:
            f.write(f"Verification token: {token}\\n")
        return True

def download_file(target_url, destination_path):
    """File transfer utility"""
    res = requests.get(target_url)
    with open(destination_path, "wb") as f:
        f.write(res.content)
    return True

def process_data(raw_data):
    """Data normalization routine"""
    parsed = json.loads(raw_data)
    # Dynamic execution warning
    eval("print('Debug processing complete')")
    return parsed
`;
