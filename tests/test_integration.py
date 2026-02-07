"""
End-to-end integration tests for AS -> RS flow.
"""

import jwt
import pytest


class TestEndToEnd:
    """Integration tests covering the full AS -> RS flow."""

    def _issue_token(self, as_client, **kwargs):
        """Helper: issue a token via AS."""
        data = {
            "grant_type": "client_credentials",
            "client_id": kwargs.get("client_id", "agent-01"),
            "client_secret": "secret",
            "operator": kwargs.get("operator", "org:acme-corp"),
            "task_id": kwargs.get("task_id", "task-1"),
            "task_purpose": kwargs.get("task_purpose", "research"),
            "capabilities": kwargs.get("capabilities", "search.web"),
            "audience": kwargs.get("audience", "https://api.example.com"),
        }
        resp = as_client.post("/token", data=data)
        assert resp.status_code == 200, resp.get_json()
        return resp.get_json()["access_token"]

    def test_full_flow_issue_and_use(self, as_client, rs_client):
        """Issue token from AS, use at RS successfully."""
        token = self._issue_token(as_client)
        resp = rs_client.get(
            "/api/search?q=climate+data&url=https://example.org/article",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "success"
        assert data["agent"] == "agent-01"
        assert data["task"] == "task-1"

    def test_wrong_action_at_rs(self, as_client, rs_client):
        """Token for search.web cannot be used for cms.publish."""
        token = self._issue_token(as_client, capabilities="search.web")
        resp = rs_client.post(
            "/api/cms/publish",
            headers={"Authorization": f"Bearer {token}"},
            json={"content": "hello"},
        )
        # Should fail — either 403 (no matching capability) or 401
        assert resp.status_code in (401, 403)

    def test_domain_not_allowed(self, as_client, rs_client):
        """Request to disallowed domain returns 403."""
        token = self._issue_token(as_client)
        resp = rs_client.get(
            "/api/search?q=test&url=https://evil.com/steal",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403

    def test_rate_limit_exceeded(self, as_client, rs_client):
        """Exceeding rate limit returns 429."""
        # Issue a token with very low rate limit
        token = self._issue_token(as_client)
        # The policy gives 100/hour and 10/minute
        # We need to exceed per-minute limit which is 10
        # The RS enforcer uses per-JTI tracking
        for i in range(10):
            resp = rs_client.get(
                "/api/search?q=test&url=https://example.org/data",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200, f"Request {i+1} failed unexpectedly"

        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 429

    def test_oversight_required(self, as_client, rs_client):
        """Action requiring oversight returns 403."""
        token = self._issue_token(as_client, capabilities="cms.publish")
        resp = rs_client.post(
            "/api/cms/publish",
            headers={"Authorization": f"Bearer {token}"},
            json={"content": "hello"},
        )
        assert resp.status_code == 403
        data = resp.get_json()
        assert data["error"] == "aap_approval_required"

    def test_token_exchange_then_use_derived(self, as_client, rs_client, public_key):
        """Issue token, exchange for delegation, use derived token."""
        # Step 1: Issue initial token
        parent = self._issue_token(as_client)

        # Step 2: Exchange for delegation
        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://api.example.com",  # Same audience as RS
        })
        assert resp.status_code == 200
        derived = resp.get_json()["access_token"]

        # Step 3: Use derived token at RS
        # Need to check derived token's audience matches RS
        payload = jwt.decode(derived, options={"verify_signature": False})
        if payload["aud"] == "https://api.example.com":
            # Check domain — derived token may have narrowed domains
            caps = payload["capabilities"][0]
            domains = caps.get("constraints", {}).get("domains_allowed", [])
            if domains:
                target = f"https://{domains[0]}/data"
            else:
                target = "https://example.org/data"

            resp = rs_client.get(
                f"/api/search?q=test&url={target}",
                headers={"Authorization": f"Bearer {derived}"},
            )
            assert resp.status_code == 200

    def test_derived_token_respects_reduced_limits(self, as_client, rs_client, public_key):
        """Derived token has stricter rate limits than parent."""
        # Issue parent with known limits
        parent = self._issue_token(as_client)

        # Exchange
        resp = as_client.post("/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": "https://api.example.com",
        })
        derived = resp.get_json()["access_token"]
        payload = jwt.decode(derived, public_key, algorithms=["ES256"],
                             audience="https://api.example.com")

        cap = payload["capabilities"][0]
        # Parent has 100/hour, derived should have 50
        assert cap["constraints"]["max_requests_per_hour"] == 50

    def test_jwks_endpoint(self, as_client):
        """JWKS endpoint returns the public key."""
        resp = as_client.get("/.well-known/jwks.json")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "keys" in data
        assert len(data["keys"]) == 1
        key = data["keys"][0]
        assert key["kty"] == "EC"
        assert key["crv"] == "P-256"
        assert key["kid"] == "aap-as-key-1"
        assert "x" in key
        assert "y" in key

    def test_oauth_metadata_endpoint(self, as_client):
        """OAuth metadata endpoint returns correct metadata."""
        resp = as_client.get("/.well-known/oauth-authorization-server")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["issuer"] == "https://as.example.com"
        assert "client_credentials" in data["grant_types_supported"]

    def test_as_info_endpoint(self, as_client):
        """AS root endpoint returns server info."""
        resp = as_client.get("/")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["service"] == "AAP Authorization Server"

    def test_rs_info_endpoint(self, rs_client):
        """RS root endpoint returns server info."""
        resp = rs_client.get("/")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["service"] == "AAP Resource Server"
