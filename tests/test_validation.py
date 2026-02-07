"""
Tests for Resource Server token validation.
"""

import jwt
import time
import pytest


class TestTokenValidation:
    """Tests for RS token validation (Section 7)."""

    def test_valid_token_passes(self, rs_client, make_token):
        """Valid token passes all validation."""
        token = make_token()
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200

    def test_expired_token_rejected(self, rs_client, make_token):
        """Expired token returns 401."""
        token = make_token(exp_offset=-3600)  # Expired 1 hour ago
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "invalid_token"

    def test_wrong_audience_rejected(self, rs_client, make_token):
        """Token with wrong audience returns 401."""
        token = make_token(audience="https://wrong-rs.example.com")
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "invalid_token"

    def test_untrusted_issuer_rejected(self, rs_client, make_token):
        """Token from untrusted issuer returns 401."""
        token = make_token(issuer="https://evil-as.example.com")
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "invalid_token"

    def test_invalid_signature_rejected(self, rs_client):
        """Token with invalid signature returns 401."""
        # Create a token signed with a different key
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        import uuid

        bad_key = ec.generate_private_key(ec.SECP256R1())
        bad_pem = bad_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        now = int(time.time())
        payload = {
            "iss": "https://as.example.com",
            "sub": "agent-01",
            "aud": "https://api.example.com",
            "exp": now + 3600,
            "iat": now,
            "jti": str(uuid.uuid4()),
            "agent": {"id": "agent-01", "type": "llm-autonomous", "operator": "org:acme-corp"},
            "task": {"id": "task-1", "purpose": "research", "created_at": now},
            "capabilities": [{"action": "search.web", "constraints": {}}],
            "delegation": {"depth": 0, "max_depth": 2, "chain": ["agent-01"]},
        }
        token = jwt.encode(payload, bad_pem, algorithm="ES256")

        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "invalid_token"

    def test_missing_agent_claim_rejected(self, rs_client, private_key):
        """Token without agent claim returns 401."""
        import uuid
        now = int(time.time())
        payload = {
            "iss": "https://as.example.com",
            "sub": "agent-01",
            "aud": "https://api.example.com",
            "exp": now + 3600,
            "iat": now,
            "jti": str(uuid.uuid4()),
            "task": {"id": "task-1", "purpose": "research", "created_at": now},
            "capabilities": [{"action": "search.web"}],
            "delegation": {"depth": 0, "max_depth": 2, "chain": ["agent-01"]},
        }
        token = jwt.encode(payload, private_key, algorithm="ES256")

        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 401

    def test_missing_task_claim_rejected(self, rs_client, private_key):
        """Token without task claim returns 401."""
        import uuid
        now = int(time.time())
        payload = {
            "iss": "https://as.example.com",
            "sub": "agent-01",
            "aud": "https://api.example.com",
            "exp": now + 3600,
            "iat": now,
            "jti": str(uuid.uuid4()),
            "agent": {"id": "agent-01", "type": "llm-autonomous", "operator": "org:acme-corp"},
            "capabilities": [{"action": "search.web"}],
            "delegation": {"depth": 0, "max_depth": 2, "chain": ["agent-01"]},
        }
        token = jwt.encode(payload, private_key, algorithm="ES256")

        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 401

    def test_agent_missing_id_rejected(self, rs_client, make_token, private_key):
        """Agent claim without id returns 401."""
        import uuid
        now = int(time.time())
        payload = {
            "iss": "https://as.example.com",
            "sub": "agent-01",
            "aud": "https://api.example.com",
            "exp": now + 3600,
            "iat": now,
            "jti": str(uuid.uuid4()),
            "agent": {"type": "llm-autonomous", "operator": "org:acme-corp"},
            "task": {"id": "task-1", "purpose": "research", "created_at": now},
            "capabilities": [{"action": "search.web", "constraints": {}}],
            "delegation": {"depth": 0, "max_depth": 2, "chain": ["agent-01"]},
        }
        token = jwt.encode(payload, private_key, algorithm="ES256")

        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 401

    def test_excessive_delegation_rejected(self, rs_client, make_token):
        """Token with depth > max_depth returns 403."""
        token = make_token(
            delegation={"depth": 3, "max_depth": 2, "chain": ["a", "b", "c", "d"]}
        )
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403
        assert resp.get_json()["error"] == "aap_constraint_violation"

    def test_invalid_chain_length_rejected(self, rs_client, make_token):
        """Token where chain length != depth+1 returns 403."""
        token = make_token(
            delegation={"depth": 1, "max_depth": 2, "chain": ["a"]}  # should be 2 entries
        )
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403

    def test_missing_authorization_header(self, rs_client):
        """Request without Authorization header returns 401."""
        resp = rs_client.get("/api/search?q=test")
        assert resp.status_code == 401

    def test_malformed_bearer_token(self, rs_client):
        """Malformed Authorization header returns 401."""
        resp = rs_client.get(
            "/api/search?q=test",
            headers={"Authorization": "Basic abc123"},
        )
        assert resp.status_code == 401
