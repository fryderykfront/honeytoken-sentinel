"""Tests for canary token & decoy artifact generators."""

from honeytoken_sentinel.generator import generate_honeytoken
from honeytoken_sentinel.models import CreateTokenRequest, TokenType


def test_generate_env_secret() -> None:
    req = CreateTokenRequest(
        name="Prod Billing Env",
        token_type=TokenType.ENV_SECRET,
        memo="/srv/app/.env",
        service_name="billing-api",
    )
    tok = generate_honeytoken(req, base_url="https://sentinel.example.com")
    assert tok.token_id.startswith("ht_")
    assert tok.secret_value.startswith("AKIA")
    assert len(tok.secret_value) == 20
    assert tok.artifact_filename == "prod-billing-env.env"
    assert "AWS_ACCESS_KEY_ID=" in tok.artifact_content
    assert "OPENAI_API_KEY=sk-proj-" in tok.artifact_content
    assert "https://sentinel.example.com/decoy/api/" in tok.decoy_url
    assert any(m.technique_id == "T1552.001" for m in tok.mitre_techniques)


def test_generate_decoy_api() -> None:
    req = CreateTokenRequest(
        name="Admin Export API",
        token_type=TokenType.DECOY_API,
        service_name="admin-gw",
    )
    tok = generate_honeytoken(req, base_url="http://localhost:8080/")
    assert tok.secret_value.startswith("snt_live_")
    assert tok.decoy_url.startswith(f"http://localhost:8080/decoy/api/{tok.token_id}/")
    assert "Authorization: Bearer" in tok.artifact_content
    assert any(m.technique_id == "T1595.002" for m in tok.mitre_techniques)


def test_generate_ssh_key() -> None:
    req = CreateTokenRequest(
        name="Bastion Deploy",
        token_type=TokenType.SSH_KEY,
        service_name="bastion-eu",
    )
    tok = generate_honeytoken(req, base_url="http://localhost:8080")
    assert tok.secret_value.startswith("SHA256:")
    assert "-----BEGIN OPENSSH PRIVATE KEY-----" in tok.artifact_content
    assert "-----END OPENSSH PRIVATE KEY-----" in tok.artifact_content
    assert tok.metadata["ssh_fingerprint"] == tok.secret_value
    assert "sentinel-ssh-hook.sh" in tok.metadata["authorized_keys_entry"]
    assert any(m.technique_id == "T1552.004" for m in tok.mitre_techniques)


def test_generate_tracking_url() -> None:
    req = CreateTokenRequest(
        name="Runbook Pixel",
        token_type=TokenType.TRACKING_URL,
        redirect_url="https://intranet.example.com/docs",
    )
    tok = generate_honeytoken(req, base_url="http://localhost:8080")
    assert tok.decoy_url.startswith(f"http://localhost:8080/t/{tok.token_id}/")
    assert "<img src=" in tok.artifact_content
    assert tok.metadata["redirect_url"] == "https://intranet.example.com/docs"
