"""
Tests for constraint enforcement in the Resource Server.
"""

import pytest
import time


class TestRateLimits:
    """Tests for rate limiting constraints."""

    def test_hourly_rate_limit_allows_within_limit(self, rs_client, make_token):
        """Requests within hourly limit succeed."""
        token = make_token(capabilities=[{
            "action": "search.web",
            "constraints": {
                "max_requests_per_hour": 5,
                "domains_allowed": ["example.org"],
            },
        }])
        for _ in range(5):
            resp = rs_client.get(
                "/api/search?q=test&url=https://example.org/data",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200

    def test_hourly_rate_limit_denies_over_limit(self, rs_client, make_token):
        """Request exceeding hourly limit returns 429."""
        token = make_token(capabilities=[{
            "action": "search.web",
            "constraints": {
                "max_requests_per_hour": 3,
                "domains_allowed": ["example.org"],
            },
        }])
        for _ in range(3):
            resp = rs_client.get(
                "/api/search?q=test&url=https://example.org/data",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200

        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 429

    def test_per_minute_rate_limit_denies_over_limit(self, rs_client, make_token):
        """Request exceeding per-minute limit returns 429."""
        token = make_token(capabilities=[{
            "action": "search.web",
            "constraints": {
                "max_requests_per_minute": 2,
                "domains_allowed": ["example.org"],
            },
        }])
        for _ in range(2):
            resp = rs_client.get(
                "/api/search?q=test&url=https://example.org/data",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200

        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 429

    def test_daily_rate_limit_denies_over_limit(self, rs_client, make_token):
        """Request exceeding daily limit returns 429."""
        token = make_token(capabilities=[{
            "action": "search.web",
            "constraints": {
                "max_requests_per_day": 2,
                "domains_allowed": ["example.org"],
            },
        }])
        for _ in range(2):
            resp = rs_client.get(
                "/api/search?q=test&url=https://example.org/data",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200

        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 429


class TestDomainConstraints:
    """Tests for domain allowlist/blocklist constraints."""

    def test_allowed_domain_passes(self, rs_client, make_token):
        """Request to allowed domain succeeds."""
        token = make_token()
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200

    def test_disallowed_domain_blocked(self, rs_client, make_token):
        """Request to non-allowed domain returns 403."""
        token = make_token()
        resp = rs_client.get(
            "/api/search?q=test&url=https://malicious.com/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403

    def test_subdomain_matching(self, rs_client, make_token):
        """Subdomain of allowed domain succeeds (DNS suffix matching)."""
        token = make_token()
        resp = rs_client.get(
            "/api/search?q=test&url=https://sub.example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200

    def test_blocked_domain_takes_precedence(self, rs_client, make_token):
        """Blocked domain is rejected even if it matches allowlist."""
        token = make_token(capabilities=[{
            "action": "search.web",
            "constraints": {
                "domains_allowed": ["example.org"],
                "domains_blocked": ["evil.example.org"],
            },
        }])
        resp = rs_client.get(
            "/api/search?q=test&url=https://evil.example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403


class TestTimeWindowConstraints:
    """Tests for time window constraints."""

    def test_within_time_window_passes(self, rs_client, make_token):
        """Request within time window succeeds."""
        from datetime import datetime, timedelta

        start = (datetime.utcnow() - timedelta(hours=1)).isoformat() + "Z"
        end = (datetime.utcnow() + timedelta(hours=1)).isoformat() + "Z"

        token = make_token(capabilities=[{
            "action": "search.web",
            "constraints": {
                "domains_allowed": ["example.org"],
                "time_window": {"start": start, "end": end},
            },
        }])
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200

    def test_outside_time_window_fails(self, rs_client, make_token):
        """Request outside time window returns 403."""
        from datetime import datetime, timedelta

        # Window in the past
        start = (datetime.utcnow() - timedelta(hours=2)).isoformat() + "Z"
        end = (datetime.utcnow() - timedelta(hours=1)).isoformat() + "Z"

        token = make_token(capabilities=[{
            "action": "search.web",
            "constraints": {
                "domains_allowed": ["example.org"],
                "time_window": {"start": start, "end": end},
            },
        }])
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403


class TestDataConstraints:
    """Tests for data/method constraints."""

    def test_allowed_method_passes(self, rs_client, make_token):
        """Correct HTTP method succeeds."""
        token = make_token(capabilities=[{
            "action": "search.web",
            "constraints": {
                "domains_allowed": ["example.org"],
                "allowed_methods": ["GET"],
            },
        }])
        resp = rs_client.get(
            "/api/search?q=test&url=https://example.org/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200

    def test_disallowed_method_fails(self, rs_client, make_token):
        """Wrong HTTP method returns 403."""
        token = make_token(capabilities=[{
            "action": "cms.create_draft",
            "constraints": {
                "allowed_methods": ["GET"],  # POST not allowed
            },
        }])
        resp = rs_client.post(
            "/api/cms/draft",
            headers={"Authorization": f"Bearer {token}"},
            json={"title": "test"},
        )
        assert resp.status_code == 403

    def test_max_request_size_passes(self, rs_client, make_token):
        """Request under size limit succeeds."""
        token = make_token(capabilities=[{
            "action": "cms.create_draft",
            "constraints": {
                "max_request_size": 10000,
            },
        }])
        resp = rs_client.post(
            "/api/cms/draft",
            headers={"Authorization": f"Bearer {token}"},
            json={"title": "test"},
        )
        assert resp.status_code == 200

    def test_max_request_size_exceeded(self, rs_client, make_token):
        """Request over size limit returns 413."""
        token = make_token(capabilities=[{
            "action": "cms.create_draft",
            "constraints": {
                "max_request_size": 10,  # Very small limit
            },
        }])
        resp = rs_client.post(
            "/api/cms/draft",
            headers={"Authorization": f"Bearer {token}"},
            json={"title": "x" * 100},
        )
        assert resp.status_code == 413


class TestEmptyConstraints:
    """Tests for empty constraints handling."""

    def test_empty_constraints_allows_everything(self, rs_client, make_token):
        """Empty constraints {} means no restrictions."""
        token = make_token(capabilities=[{
            "action": "search.web",
            "constraints": {},
        }])
        resp = rs_client.get(
            "/api/search?q=test&url=https://anything.example.com/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200

    def test_no_constraints_key_allows_everything(self, rs_client, make_token):
        """Missing constraints key means no restrictions."""
        token = make_token(capabilities=[{
            "action": "search.web",
        }])
        resp = rs_client.get(
            "/api/search?q=test&url=https://anything.example.com/data",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
