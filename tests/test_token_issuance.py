"""
Tests for Authorization Server token issuance.
"""

import jwt
import pytest


class TestTokenIssuance:
    """Tests for initial token issuance via client_credentials grant."""

    def test_issue_token_success(self, as_client):
        """Token issuance returns a valid access token."""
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
        assert resp.status_code == 200
        data = resp.get_json()
        assert "access_token" in data
        assert data["token_type"] == "Bearer"
        assert data["expires_in"] > 0

    def test_token_has_standard_jwt_claims(self, as_client, public_key):
        """Issued token contains standard JWT claims."""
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
        token = resp.get_json()["access_token"]
        payload = jwt.decode(token, public_key, algorithms=["ES256"], audience="https://api.example.com")

        for claim in ("iss", "sub", "aud", "exp", "iat", "jti"):
            assert claim in payload, f"Missing standard claim: {claim}"

    def test_token_has_agent_claim(self, as_client, public_key):
        """Issued token contains agent claim with required fields."""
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
        token = resp.get_json()["access_token"]
        payload = jwt.decode(token, public_key, algorithms=["ES256"], audience="https://api.example.com")

        agent = payload["agent"]
        assert agent["id"] == "agent-01"
        assert agent["type"] == "llm-autonomous"
        assert agent["operator"] == "org:acme-corp"

    def test_token_has_task_claim(self, as_client, public_key):
        """Issued token contains task claim with required fields."""
        resp = as_client.post("/token", data={
            "grant_type": "client_credentials",
            "client_id": "agent-01",
            "client_secret": "secret",
            "operator": "org:acme-corp",
            "task_id": "task-42",
            "task_purpose": "data_analysis",
            "capabilities": "search.web",
            "audience": "https://api.example.com",
        })
        token = resp.get_json()["access_token"]
        payload = jwt.decode(token, public_key, algorithms=["ES256"], audience="https://api.example.com")

        task = payload["task"]
        assert task["id"] == "task-42"
        assert task["purpose"] == "data_analysis"
        assert "created_at" in task

    def test_capabilities_filtered_by_policy(self, as_client, public_key):
        """Only capabilities allowed by policy are included."""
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
        token = resp.get_json()["access_token"]
        payload = jwt.decode(token, public_key, algorithms=["ES256"], audience="https://api.example.com")

        actions = [c["action"] for c in payload["capabilities"]]
        assert "search.web" in actions
        assert "cms.create_draft" in actions

    def test_unauthorized_capabilities_error(self, as_client):
        """Requesting capabilities not in policy returns error."""
        resp = as_client.post("/token", data={
            "grant_type": "client_credentials",
            "client_id": "agent-01",
            "client_secret": "secret",
            "operator": "org:acme-corp",
            "task_id": "task-1",
            "task_purpose": "research",
            "capabilities": "admin.delete_all",
            "audience": "https://api.example.com",
        })
        assert resp.status_code == 400
        data = resp.get_json()
        assert data["error"] == "invalid_request"

    def test_operator_without_policy_error(self, as_client):
        """Operator without a policy gets an error."""
        resp = as_client.post("/token", data={
            "grant_type": "client_credentials",
            "client_id": "agent-01",
            "client_secret": "secret",
            "operator": "org:unknown-corp",
            "task_id": "task-1",
            "task_purpose": "research",
            "capabilities": "search.web",
            "audience": "https://api.example.com",
        })
        assert resp.status_code == 400
        data = resp.get_json()
        assert data["error"] == "invalid_request"

    def test_metadata_included(self, as_client, public_key):
        """Optional agent metadata is included when provided."""
        import json
        resp = as_client.post("/token", data={
            "grant_type": "client_credentials",
            "client_id": "agent-01",
            "client_secret": "secret",
            "operator": "org:acme-corp",
            "task_id": "task-1",
            "task_purpose": "research",
            "capabilities": "search.web",
            "audience": "https://api.example.com",
            "agent_metadata": json.dumps({"name": "Research Bot", "version": "2.0"}),
        })
        token = resp.get_json()["access_token"]
        payload = jwt.decode(token, public_key, algorithms=["ES256"], audience="https://api.example.com")

        assert payload["agent"]["name"] == "Research Bot"
        assert payload["agent"]["version"] == "2.0"

    def test_oversight_included(self, as_client, public_key):
        """Oversight claim is included when policy defines it."""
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
        token = resp.get_json()["access_token"]
        payload = jwt.decode(token, public_key, algorithms=["ES256"], audience="https://api.example.com")

        assert "oversight" in payload
        assert "requires_human_approval_for" in payload["oversight"]

    def test_invalid_client_secret(self, as_client):
        """Wrong client secret returns 401."""
        resp = as_client.post("/token", data={
            "grant_type": "client_credentials",
            "client_id": "agent-01",
            "client_secret": "wrong",
            "operator": "org:acme-corp",
        })
        assert resp.status_code == 401

    def test_missing_client_id(self, as_client):
        """Missing client_id returns 401."""
        resp = as_client.post("/token", data={
            "grant_type": "client_credentials",
            "client_secret": "secret",
        })
        assert resp.status_code == 401

    def test_unsupported_grant_type(self, as_client):
        """Unsupported grant_type returns 400."""
        resp = as_client.post("/token", data={
            "grant_type": "authorization_code",
            "client_id": "agent-01",
            "client_secret": "secret",
        })
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "unsupported_grant_type"
