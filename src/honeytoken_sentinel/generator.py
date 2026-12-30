"""Canary token and decoy artifact generators (.env, decoy API, SSH key, tracking URL)."""

from __future__ import annotations

import base64
import hashlib
import secrets
import string
from datetime import UTC, datetime

from honeytoken_sentinel.models import (
    CreateTokenRequest,
    Honeytoken,
    MitreTechnique,
    TokenType,
)

MITRE_MAPPING: dict[TokenType, list[MitreTechnique]] = {
    TokenType.ENV_SECRET: [
        MitreTechnique(
            technique_id="T1552.001",
            tactic="Credential Access",
            name="Unsecured Credentials: Credentials In Files",
        ),
        MitreTechnique(
            technique_id="T1078.004",
            tactic="Initial Access",
            name="Valid Accounts: Cloud Accounts",
        ),
    ],
    TokenType.DECOY_API: [
        MitreTechnique(
            technique_id="T1595.002",
            tactic="Reconnaissance",
            name="Active Scanning: Vulnerability Scanning",
        ),
        MitreTechnique(
            technique_id="T1087",
            tactic="Discovery",
            name="Account Discovery",
        ),
    ],
    TokenType.SSH_KEY: [
        MitreTechnique(
            technique_id="T1552.004",
            tactic="Credential Access",
            name="Unsecured Credentials: Private Keys",
        ),
        MitreTechnique(
            technique_id="T1021.004",
            tactic="Lateral Movement",
            name="Remote Services: SSH",
        ),
    ],
    TokenType.TRACKING_URL: [
        MitreTechnique(
            technique_id="T1593",
            tactic="Reconnaissance",
            name="Search Open Websites/Domains",
        ),
        MitreTechnique(
            technique_id="T1083",
            tactic="Discovery",
            name="File and Directory Discovery",
        ),
    ],
}


def _random_alnum(length: int, alphabet: str = string.ascii_uppercase + string.digits) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _slugify(name: str) -> str:
    cleaned = "".join(c.lower() if c.isalnum() else "-" for c in name).strip("-")
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned or "decoy"


def _build_decoy_openssh_key(comment: str) -> tuple[str, str, str]:
    """Generate a syntactically realistic Ed25519 decoy keypair (non-production canary).

    Returns (private_key_pem, public_key_line, sha256_fingerprint).
    """
    raw_pub = secrets.token_bytes(32)
    pub_b64 = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + raw_pub).decode(
        "ascii"
    )
    fingerprint_digest = hashlib.sha256(base64.b64decode(pub_b64)).digest()
    fingerprint = "SHA256:" + base64.b64encode(fingerprint_digest).decode("ascii").rstrip("=")
    public_line = f"ssh-ed25519 {pub_b64} {comment}"

    # Construct a realistic OpenSSH private key block (canary decoy)
    body_bytes = b"openssh-key-v1\x00" + secrets.token_bytes(224)
    b64_body = base64.b64encode(body_bytes).decode("ascii")
    wrapped = "\n".join(b64_body[i : i + 70] for i in range(0, len(b64_body), 70))
    private_pem = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        f"{wrapped}\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    )
    return private_pem, public_line, fingerprint


def generate_honeytoken(req: CreateTokenRequest, base_url: str) -> Honeytoken:
    """Create a complete Honeytoken with realistic decoy artifacts."""
    base = base_url.rstrip("/")
    token_id = f"ht_{secrets.token_hex(8)}"
    slug = _slugify(req.name)
    created_at = datetime.now(UTC)
    mitre = MITRE_MAPPING[req.token_type]

    if req.token_type == TokenType.ENV_SECRET:
        aws_key_id = f"AKIA{_random_alnum(16)}"
        aws_secret = secrets.token_urlsafe(30)
        openai_decoy = f"sk-proj-{secrets.token_urlsafe(36)}"
        db_pass = secrets.token_urlsafe(18)
        decoy_url = f"{base}/decoy/api/{token_id}/v1/secrets/verify"
        artifact_filename = f"{slug}.env"
        artifact_content = (
            f"# {req.service_name} production environment configuration\n"
            f"# Generated: {created_at.strftime('%Y-%m-%d')}\n"
            f"APP_ENV=production\n"
            f"SERVICE_NAME={req.service_name}\n"
            f"INTERNAL_API_ENDPOINT={decoy_url}\n"
            f"AWS_ACCESS_KEY_ID={aws_key_id}\n"
            f"AWS_SECRET_ACCESS_KEY={aws_secret}\n"
            f"OPENAI_API_KEY={openai_decoy}\n"
            f"DATABASE_URL=postgresql://svc_admin:{db_pass}@db.{req.service_name}.internal:5432/prod\n"
        )
        return Honeytoken(
            token_id=token_id,
            name=req.name,
            token_type=req.token_type,
            secret_value=aws_key_id,
            decoy_url=decoy_url,
            memo=req.memo,
            tags=req.tags,
            metadata={
                "aws_access_key_id": aws_key_id,
                "openai_api_key": openai_decoy,
                "service_name": req.service_name,
            },
            artifact_filename=artifact_filename,
            artifact_content=artifact_content,
            mitre_techniques=mitre,
            created_at=created_at,
        )

    if req.token_type == TokenType.DECOY_API:
        bearer_token = f"snt_live_{secrets.token_urlsafe(24)}"
        decoy_url = f"{base}/decoy/api/{token_id}/v1/admin/export"
        artifact_filename = f"{slug}_api_client.txt"
        artifact_content = (
            f"# Internal Admin API Decoy ({req.service_name})\n"
            f"ENDPOINT={decoy_url}\n"
            f"AUTH_HEADER=Authorization: Bearer {bearer_token}\n"
            f"\n"
            f"# Example curl:\n"
            f'curl -sS -H "Authorization: Bearer {bearer_token}" "{decoy_url}"\n'
        )
        return Honeytoken(
            token_id=token_id,
            name=req.name,
            token_type=req.token_type,
            secret_value=bearer_token,
            decoy_url=decoy_url,
            memo=req.memo,
            tags=req.tags,
            metadata={
                "service_name": req.service_name,
                "expected_header": f"Bearer {bearer_token}",
            },
            artifact_filename=artifact_filename,
            artifact_content=artifact_content,
            mitre_techniques=mitre,
            created_at=created_at,
        )

    if req.token_type == TokenType.SSH_KEY:
        comment = f"deploy@{req.service_name}.internal"
        private_pem, public_line, fingerprint = _build_decoy_openssh_key(comment)
        ingest_url = f"{base}/ingest/ssh-auth"
        authorized_keys_entry = (
            f'command="/usr/local/bin/sentinel-ssh-hook.sh {token_id} {ingest_url}",'
            f"no-port-forwarding,no-X11-forwarding,no-agent-forwarding {public_line}"
        )
        artifact_filename = f"{slug}_id_ed25519"
        return Honeytoken(
            token_id=token_id,
            name=req.name,
            token_type=req.token_type,
            secret_value=fingerprint,
            decoy_url=ingest_url,
            memo=req.memo,
            tags=req.tags,
            metadata={
                "ssh_fingerprint": fingerprint,
                "public_key": public_line,
                "authorized_keys_entry": authorized_keys_entry,
                "service_name": req.service_name,
            },
            artifact_filename=artifact_filename,
            artifact_content=private_pem,
            mitre_techniques=mitre,
            created_at=created_at,
        )

    # TokenType.TRACKING_URL
    tracking_secret = secrets.token_urlsafe(12)
    decoy_url = f"{base}/t/{token_id}/doc/{slug}.png?ref={tracking_secret}"
    artifact_filename = f"{slug}_tracking_snippet.md"
    artifact_content = (
        f"<!-- Embed in internal wiki, PDF, or runbook -->\n"
        f"Tracking URL: {decoy_url}\n"
        f'HTML Pixel: <img src="{decoy_url}" width="1" height="1" alt="" />\n'
        f"Markdown: ![architecture]({decoy_url})\n"
    )
    return Honeytoken(
        token_id=token_id,
        name=req.name,
        token_type=req.token_type,
        secret_value=tracking_secret,
        decoy_url=decoy_url,
        memo=req.memo,
        tags=req.tags,
        metadata={
            "redirect_url": req.redirect_url,
            "service_name": req.service_name,
        },
        artifact_filename=artifact_filename,
        artifact_content=artifact_content,
        mitre_techniques=mitre,
        created_at=created_at,
    )
