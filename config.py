"""
config.py - Configuration settings for SBOM-Secure
"""

import os

# Flask Configuration
DEBUG = os.getenv('FLASK_DEBUG', 'True').lower() == 'true'
HOST = os.getenv('FLASK_HOST', '0.0.0.0')
PORT = int(os.getenv('FLASK_PORT', 5000))

# File Upload Configuration
MAX_UPLOAD_SIZE = int(os.getenv('MAX_UPLOAD_SIZE', 50 * 1024 * 1024))  # 50 MB
ALLOWED_EXTENSIONS = {'txt', 'json', 'zip'}

# Security Configuration
DETECTION_THRESHOLD = int(os.getenv('DETECTION_THRESHOLD', 2))  # Damerau-Levenshtein threshold
ENABLE_CORS = os.getenv('ENABLE_CORS', 'true').lower() == 'true'

# Logging Configuration
LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')

# Optional dependency-confusion context
PRIVATE_REGISTRIES = tuple(
    value.strip() for value in os.getenv('PRIVATE_REGISTRIES', '').split(',')
    if value.strip()
)
INTERNAL_PACKAGE_NAMESPACES = tuple(
    value.strip() for value in os.getenv('INTERNAL_PACKAGE_NAMESPACES', '').split(',')
    if value.strip()
)
