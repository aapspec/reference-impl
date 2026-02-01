# AAP Reference Implementation

Reference implementation of the Agent Authorization Profile (AAP) protocol.

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.9%2B-blue)](https://www.python.org/)

## Overview

This is the reference implementation of AAP, providing:
- **Authorization Server (AS)**: Issues AAP tokens
- **Resource Server (RS)**: Validates and enforces AAP tokens
- **Agent Client**: Example agent that requests and uses tokens
- **Validation Library**: Token validation and constraint enforcement

## Architecture

```
reference-impl/
├── as/                   # Authorization Server
│   ├── server.py         # Main AS server
│   ├── token_issuer.py   # Token generation
│   └── config.py         # AS configuration
├── rs/                   # Resource Server
│   ├── server.py         # Main RS server
│   ├── validator.py      # Token validation
│   └── enforcer.py       # Constraint enforcement
├── agent/                # Example agent client
│   ├── client.py         # Token request client
│   └── actions.py        # Agent capabilities
├── lib/                  # Shared libraries
│   ├── validation.py     # Token validation
│   ├── schemas.py        # JSON Schema validation
│   └── constraints.py    # Constraint enforcement
├── tests/                # Test suite
│   ├── test_as.py
│   ├── test_rs.py
│   └── test_validation.py
├── scripts/              # Utility scripts
│   ├── generate_keys.sh  # Generate signing keys
│   └── run_demo.sh       # Run demo scenario
├── examples/             # Example scenarios
│   ├── research_agent/   # Research agent example
│   └── delegated_tool/   # Delegation example
└── docs/                 # Implementation docs
    ├── setup.md
    └── api.md
```

## Quick Start

### Prerequisites

- Python 3.9+
- pip
- OpenSSL (for key generation)

### Installation

```bash
# Clone repository
git clone https://github.com/aapspec/reference-impl.git
cd reference-impl

# Install dependencies
pip install -r requirements.txt

# Generate signing keys
bash scripts/generate_keys.sh
```

### Running the Servers

**Authorization Server:**
```bash
cd as
python server.py
# Runs on http://localhost:8080
```

**Resource Server:**
```bash
cd rs
python server.py
# Runs on http://localhost:8081
```

### Request a Token

```bash
curl -X POST http://localhost:8080/token \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "client_id": "agent-01",
    "client_secret": "secret",
    "agent": {
      "id": "agent-01",
      "type": "llm-autonomous",
      "operator": "org:example"
    },
    "task": {
      "id": "task-001",
      "purpose": "research_climate_data"
    },
    "capabilities": ["search.web"]
  }'
```

### Use the Token

```bash
# Call protected resource
curl -X GET http://localhost:8081/api/search \
  -H "Authorization: Bearer <token>"
```

## Features

### Authorization Server

- ✅ Token issuance with AAP claims
- ✅ Multiple signing algorithms (HS256, RS256, ES256)
- ✅ Client authentication
- ✅ Template-based token generation
- ✅ Delegation support

### Resource Server

- ✅ Token validation (signature, expiration, audience)
- ✅ Constraint enforcement (rate limits, domains, time windows)
- ✅ Capability verification
- ✅ Delegation chain validation
- ✅ Audit logging

### Validation Library

- ✅ JSON Schema validation against AAP schemas
- ✅ Constraint checking
- ✅ Delegation depth verification
- ✅ Time window enforcement
- ✅ Rate limit tracking

## Configuration

### Authorization Server (`as/config.yaml`)

```yaml
server:
  host: 0.0.0.0
  port: 8080

signing:
  algorithm: HS256
  key_file: keys/signing_key.pem

tokens:
  default_ttl: 3600  # 1 hour
  max_ttl: 86400     # 24 hours
```

### Resource Server (`rs/config.yaml`)

```yaml
server:
  host: 0.0.0.0
  port: 8081

validation:
  verify_signature: true
  enforce_constraints: true
  check_delegation: true

rate_limiting:
  enabled: true
  storage: redis
```

## Examples

See `examples/` directory for complete scenarios:

- **Research Agent**: Agent with web search capability
- **Delegated Tool**: Agent delegating to specialized tool
- **CMS Agent**: Content management with oversight
- **Time-Constrained**: Backup agent with time windows

## Testing

```bash
# Run all tests
pytest tests/

# Run specific test suite
pytest tests/test_validation.py

# Run with coverage
pytest --cov=. tests/
```

## Development Status

- [x] Core token validation
- [x] Basic constraint enforcement
- [ ] Complete delegation support
- [ ] Redis rate limiting backend
- [ ] PostgreSQL audit log backend
- [ ] Docker deployment
- [ ] Kubernetes manifests
- [ ] Load testing results

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines.

## Links

- 📖 [AAP Specification](https://github.com/aapspec/spec)
- 📋 [JSON Schemas](https://github.com/aapspec/schemas)
- 🧪 [Test Vectors](https://github.com/aapspec/test-vectors)
- 🌐 [Website](https://aap-protocol.org)

## License

Apache License 2.0 - See [LICENSE](LICENSE)
