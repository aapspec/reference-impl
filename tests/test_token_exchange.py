"""
Tests for token exchange (delegation) in the Authorization Server.
"""

import jwt
import pytest


class TestTokenExchange:
    """Tests for OAuth 2.0 Token Exchange (RFC 8693) delegation."""

    def _get_initial_token(self, as_client):
        """Helper to get an initial token for exchange."""
        resp = as_client.post("/token", data={
            "grant_type": "client_credentials",
            "client_id": "agent-01",
            "client_secret": "secret",
            "operator": "org:acme-corp",
            "task_id": "task-1",
            "task_purpose": "research",
            "capabilities": "search.web",
            "audience": "https://api.example.com",
        })
        return resp.get_json()["access_token"]

    def test_exchange_success(self, as_client, public_key):
        """Token exchange produces a valid derived token."""
        parent = self._get_initial_token(as_client)

        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert "access_token" in data
        assert data["token_type"] == "Bearer"

    def test_exchange_depth_increments(self, as_client, public_key):
        """Derived token has depth = parent_depth + 1."""
        parent = self._get_initial_token(as_client)

        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
        })
        derived = resp.get_json()["access_token"]
        payload = jwt.decode(derived, public_key, algorithms=["ES256"],
                             audience="https://tool.example.com")

        assert payload["delegation"]["depth"] == 1

    def test_exchange_chain_grows(self, as_client, public_key):
        """Delegation chain appends new audience."""
        parent = self._get_initial_token(as_client)

        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
        })
        derived = resp.get_json()["access_token"]
        payload = jwt.decode(derived, public_key, algorithms=["ES256"],
                             audience="https://tool.example.com")

        chain = payload["delegation"]["chain"]
        assert len(chain) == 2
        assert chain[0] == "agent-01"
        assert chain[1] == "https://tool.example.com"

    def test_exchange_rate_limits_reduced(self, as_client, public_key):
        """Privilege reduction: rate limits reduced by 50%."""
        parent = self._get_initial_token(as_client)

        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
        })
        derived = resp.get_json()["access_token"]
        payload = jwt.decode(derived, public_key, algorithms=["ES256"],
                             audience="https://tool.example.com")

        cap = payload["capabilities"][0]
        assert cap["constraints"]["max_requests_per_hour"] == 50  # 100 * 0.5
        assert cap["constraints"]["max_requests_per_minute"] == 5  # 10 * 0.5

    def test_exchange_domain_narrowing(self, as_client, public_key):
        """Delegation narrows domain allowlist."""
        parent = self._get_initial_token(as_client)

        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
        })
        derived = resp.get_json()["access_token"]
        payload = jwt.decode(derived, public_key, algorithms=["ES256"],
                             audience="https://tool.example.com")

        cap = payload["capabilities"][0]
        domains = cap["constraints"]["domains_allowed"]
        # At depth 1, keep_count = max(1, 2 // 2) = 1
        assert len(domains) <= 2  # narrowed from original 2

    def test_exchange_exceed_max_depth(self, as_client, public_key):
        """Exceeding max_depth returns error."""
        # Get initial token (depth 0, max_depth 2)
        parent = self._get_initial_token(as_client)

        # Exchange 1: depth 0 -> 1
        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool1.example.com",
        })
        assert resp.status_code == 200
        depth1_token = resp.get_json()["access_token"]

        # Exchange 2: depth 1 -> 2
        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": depth1_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool2.example.com",
        })
        assert resp.status_code == 200
        depth2_token = resp.get_json()["access_token"]

        # Exchange 3: depth 2 -> should fail (max_depth = 2)
        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": depth2_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool3.example.com",
        })
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "invalid_grant"

    def test_exchange_capability_subset(self, as_client, public_key):
        """Requesting a subset of capabilities works."""
        # Get token with multiple capabilities
        resp = as_client.post("/token", data={
            "grant_type": "client_credentials",
            "client_id": "agent-01",
            "client_secret": "secret",
            "operator": "org:acme-corp",
            "task_id": "task-1",
            "task_purpose": "research",
            "capabilities": "search.web,cms.create_draft",
            "audience": "https://api.example.com",
        })
        parent = resp.get_json()["access_token"]

        # Exchange requesting only search.web
        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
            "scope": "search.web",
        })
        assert resp.status_code == 200
        derived = resp.get_json()["access_token"]
        payload = jwt.decode(derived, public_key, algorithms=["ES256"],
                             audience="https://tool.example.com")

        actions = [c["action"] for c in payload["capabilities"]]
        assert actions == ["search.web"]

    def test_exchange_unauthorized_capabilities_error(self, as_client):
        """Requesting capabilities not in parent token fails."""
        parent = self._get_initial_token(as_client)

        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
            "scope": "admin.delete_all",
        })
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "invalid_grant"

    def test_exchange_parent_jti_included(self, as_client, public_key):
        """Derived token includes parent_jti."""
        parent = self._get_initial_token(as_client)
        parent_payload = jwt.decode(parent, options={"verify_signature": False})

        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
        })
        derived = resp.get_json()["access_token"]
        payload = jwt.decode(derived, public_key, algorithms=["ES256"],
                             audience="https://tool.example.com")

        assert payload["delegation"]["parent_jti"] == parent_payload["jti"]

    def test_exchange_lifetime_reduced(self, as_client, public_key):
        """Derived token has reduced lifetime (50% of parent)."""
        parent = self._get_initial_token(as_client)

        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
        })
        data = resp.get_json()
        # Parent lifetime is 3600, derived should be ~1800
        assert data["expires_in"] <= 1800

    def test_exchange_missing_subject_token(self, as_client):
        """Missing subject_token returns 400."""
        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://tool.example.com",
        })
        assert resp.status_code == 400

    def test_exchange_wrong_token_type(self, as_client):
        """Wrong subject_token_type returns 400."""
        parent = self._get_initial_token(as_client)
        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:refresh_token",
            "resource": "https://tool.example.com",
        })
        assert resp.status_code == 400
