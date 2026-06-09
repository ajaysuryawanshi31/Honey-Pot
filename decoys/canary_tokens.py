import uuid
import os


def generate_canary_file(output_path: str, callback_url: str):
    """Create a fake credentials file with an embedded canary token URL."""
    token = str(uuid.uuid4())
    content = f"""# Internal Server Credentials — CONFIDENTIAL
# Last updated: 2024-06-01

# Database
DB_HOST=internal-db.corp.local
DB_PORT=3306
DB_NAME=production_db
DB_USER=admin
DB_PASS=Sup3rS3cr3t!99

# API Keys
API_KEY_PROD=sk-prod-abc123xyz789
API_KEY_STAGING=sk-stg-def456uvw012
STRIPE_SECRET=sk_live_abcdefghijklmnop

# SSH Access
SSH_HOST=192.168.1.100
SSH_USER=deploy
SSH_PASSPHRASE=D3pl0yK3y!

# Admin Panel
ADMIN_URL=http://192.168.1.100:8080/admin
ADMIN_USER=superadmin
ADMIN_PASS=Adm!n@2024

# AWS
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_REGION=us-east-1

# Verification (internal only)
VERIFY_URL={callback_url}/canary/{token}
"""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as f:
        f.write(content)
    print(f"[Canary] Token generated: {token}")
    return token