"""
Shared test fixtures for AAP reference implementation tests.
"""

import pytest
import jwt
import time
import uuid
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def es256_key_pair():
    """Generate an in-memory ES256 key pair for testing."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


@pytest.fixture(scope="session")
def private_key(es256_key_pair):
    return es256_key_pair[0]


@pytest.fixture(scope="session")
def public_key(es256_key_pair):
    return es256_key_pair[1]


# ---------------------------------------------------------------------------
# Write keys to temp files and set env vars before importing app modules
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def keys_dir(tmp_path_factory, es256_key_pair):
    """Write key pair to a temporary directory and return the path."""
    d = tmp_path_factory.mktemp("keys")
    priv_path = d / "as_private_key.pem"
    pub_path = d / "as_public_key.pem"
    priv_path.write_bytes(es256_key_pair[0])
    pub_path.write_bytes(es256_key_pair[1])
    return d


@pytest.fixture(scope="session")
def policy_dir(tmp_path_factory):
    """Create a temporary policy directory with the test policy."""
    d = tmp_path_factory.mktemp("policies")
    policy = {
        "policy_id": "policy-research-agents-v1",
        "policy_version": "1.0",
        "applies_to": {
            "agent_type": "llm-autonomous",
            "operator": "org:acme-corp",
        },
        "allowed_capabilities": [
            {
                "action": "search.web",
                "description": "Search web within allowed domains",
                "default_constraints": {
                    "domains_allowed": ["example.org", "trusted.com"],
                    "max_requests_per_hour": 100,
                    "max_requests_per_minute": 10,
                },
            },
            {
                "action": "cms.create_draft",
                "description": "Create draft content",
                "default_constraints": {
                    "max_requests_per_hour": 20,
                },
            },
            {
                "action": "cms.publish",
                "description": "Publish content (requires approval)",
                "requires_oversight": True,
            },
            {
                "action": "data.analyze",
                "description": "Analyze data",
                "default_constraints": {
                    "max_requests_per_hour": 50,
                    "data_classification_max": "internal",
                },
            },
        ],
        "global_constraints": {
            "token_lifetime": 3600,
            "max_delegation_depth": 2,
            "require_pop": False,
        },
        "oversight": {
            "level": "approval",
            "requires_human_approval_for": ["cms.publish", "data.delete"],
            "approval_reference": "https://approval.acme-corp.com/agent-actions",
        },
        "audit": {
            "log_level": "full",
            "retention_period_days": 90,
            "compliance_framework": ["SOC2", "GDPR"],
        },
    }
    policy_file = d / "org-acme-corp.json"
    policy_file.write_text(json.dumps(policy))
    return d


# ---------------------------------------------------------------------------
# AS Flask test client
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def as_app(keys_dir, policy_dir):
    """Create the AS Flask app with test keys and policies."""
    os.environ["AAP_PRIVATE_KEY_PATH"] = str(keys_dir / "as_private_key.pem")
    os.environ["AAP_PUBLIC_KEY_PATH"] = str(keys_dir / "as_public_key.pem")
    os.environ["AAP_POLICY_PATH"] = str(policy_dir)
    os.environ["AAP_ISSUER"] = "https://as.example.com"

    # Need to add reference-impl to path so imports work
    impl_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if impl_dir not in sys.path:
        sys.path.insert(0, impl_dir)

    # Force reimport with new env vars
    import importlib
    if "as.config" in sys.modules:
        importlib.reload(sys.modules["as.config"])
    if "as.server" in sys.modules:
        importlib.reload(sys.modules["as.server"])

    from as.server import app
    app.config["TESTING"] = True
    return app


@pytest.fixture
def as_client(as_app):
    """AS Flask test client."""
    return as_app.test_client()


# ---------------------------------------------------------------------------
# RS Flask test client
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def rs_app(keys_dir):
    """Create the RS Flask app with test keys."""
    os.environ["AAP_PUBLIC_KEY_PATH"] = str(keys_dir / "as_public_key.pem")
    os.environ["AAP_RS_AUDIENCE"] = "https://api.example.com"
    os.environ["AAP_TRUSTED_ISSUERS"] = "https://as.example.com"

    impl_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if impl_dir not in sys.path:
        sys.path.insert(0, impl_dir)

    import importlib
    if "rs.server" in sys.modules:
        importlib.reload(sys.modules["rs.server"])

    from rs.server import app
    app.config["TESTING"] = True
    return app


@pytest.fixture
def rs_client(rs_app):
    """RS Flask test client."""
    return rs_app.test_client()


# ---------------------------------------------------------------------------
# Token helpers
# ---------------------------------------------------------------------------

@pytest.fixture
def make_token(private_key):
    """Factory fixture that creates signed AAP tokens."""
    def _make(
        agent_id="agent-01",
        agent_type="llm-autonomous",
        operator="org:acme-corp",
        task_id="task-1",
        task_purpose="research",
        capabilities=None,
        audience="https://api.example.com",
        issuer="https://as.example.com",
        exp_offset=3600,
        delegation=None,
        oversight=None,
        audit=None,
        extra_claims=None,
    ):
        now = int(time.time())
        if capabilities is None:
            capabilities = [
                {
                    "action": "search.web",
                    "constraints": {
                        "domains_allowed": ["example.org", "trusted.com"],
                        "max_requests_per_hour": 100,
                        "max_requests_per_minute": 10,
                    },
                }
            ]
        if delegation is None:
            delegation = {
                "depth": 0,
                "max_depth": 2,
                "chain": [agent_id],
            }

        payload = {
            "iss": issuer,
            "sub": agent_id,
            "aud": audience,
            "exp": now + exp_offset,
            "iat": now,
            "jti": str(uuid.uuid4()),
            "agent": {
                "id": agent_id,
                "type": agent_type,
                "operator": operator,
            },
            "task": {
                "id": task_id,
                "purpose": task_purpose,
                "created_at": now,
            },
            "capabilities": capabilities,
            "delegation": delegation,
        }

        if oversight:
            payload["oversight"] = oversight
        if audit:
            payload["audit"] = audit
        if extra_claims:
            payload.update(extra_claims)

        return jwt.encode(payload, private_key, algorithm="ES256", headers={"kid": "aap-as-key-1"})

    return _make
