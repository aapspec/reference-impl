"""
Tests for capability matching in the Resource Server.
"""

import pytest
from rs.capability_matcher import CapabilityMatcher


class TestCapabilityMatching:
    """Tests for action-to-capability matching."""

    def test_exact_match(self):
        """Exact action match returns the capability."""
        caps = [
            {"action": "search.web", "constraints": {}},
            {"action": "cms.publish", "constraints": {}},
        ]
        result = CapabilityMatcher.find_matching_capability(caps, "search.web")
        assert result is not None
        assert result["action"] == "search.web"

    def test_no_match_returns_none(self):
        """No matching action returns None."""
        caps = [{"action": "search.web", "constraints": {}}]
        result = CapabilityMatcher.find_matching_capability(caps, "admin.delete")
        assert result is None

    def test_case_sensitive(self):
        """Action matching is case-sensitive."""
        caps = [{"action": "Search.Web", "constraints": {}}]
        result = CapabilityMatcher.find_matching_capability(caps, "search.web")
        assert result is None

    def test_invalid_action_format_returns_none(self):
        """Invalid action format returns None (validation rejects it)."""
        caps = [{"action": "search.web", "constraints": {}}]
        result = CapabilityMatcher.find_matching_capability(caps, "123invalid")
        assert result is None

    def test_empty_capabilities(self):
        """Empty capabilities list returns None."""
        result = CapabilityMatcher.find_matching_capability([], "search.web")
        assert result is None


class TestActionFormatValidation:
    """Tests for ABNF action name format validation."""

    def test_valid_simple(self):
        assert CapabilityMatcher.validate_action_format("search") is True

    def test_valid_dotted(self):
        assert CapabilityMatcher.validate_action_format("search.web") is True

    def test_valid_multi_dot(self):
        assert CapabilityMatcher.validate_action_format("cms.content.draft") is True

    def test_valid_with_hyphen(self):
        assert CapabilityMatcher.validate_action_format("web-search") is True

    def test_valid_with_underscore(self):
        assert CapabilityMatcher.validate_action_format("web_search") is True

    def test_valid_with_digits(self):
        assert CapabilityMatcher.validate_action_format("search2.web3") is True

    def test_invalid_empty(self):
        assert CapabilityMatcher.validate_action_format("") is False

    def test_invalid_starts_with_digit(self):
        assert CapabilityMatcher.validate_action_format("123search") is False

    def test_invalid_double_dot(self):
        assert CapabilityMatcher.validate_action_format("search..web") is False

    def test_invalid_trailing_dot(self):
        assert CapabilityMatcher.validate_action_format("search.") is False

    def test_invalid_leading_dot(self):
        assert CapabilityMatcher.validate_action_format(".search") is False

    def test_invalid_special_chars(self):
        assert CapabilityMatcher.validate_action_format("search@web") is False

    def test_invalid_spaces(self):
        assert CapabilityMatcher.validate_action_format("search web") is False
