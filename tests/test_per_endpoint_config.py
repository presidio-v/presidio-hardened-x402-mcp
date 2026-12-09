"""PRESIDIO_X402_MCP_PER_ENDPOINT_JSON fails closed at startup (#106).

A per-endpoint key the parent's prefix matcher can never match leaves the
endpoint uncapped without a word, and malformed JSON used to drop every cap.
Each case below must stop the server instead.
"""

from __future__ import annotations

import pytest
from presidio_x402 import PolicyEngine
from presidio_x402.exceptions import ConfigurationError

from presidio_x402_mcp import server as srv
from presidio_x402_mcp.server import check_payment_policy

ENV = "PRESIDIO_X402_MCP_PER_ENDPOINT_JSON"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)


def _load(monkeypatch, raw: str) -> dict[str, float]:
    monkeypatch.setenv(ENV, raw)
    return srv._per_endpoint_from_env()


class TestRejected:
    @pytest.mark.parametrize(
        ("raw", "match"),
        [
            ('{"api.foo.com": 5.00}', "https:// or http://"),
            ('{"ftp://api.foo.com": 5.00}', "https:// or http://"),
            ('{"//api.foo.com": 5.00}', "https:// or http://"),
            ('{"https://": 5.00}', "no host"),
            ('{"https:///path": 5.00}', "no host"),
            ('{"https://user:pw@api.foo.com": 5.00}', "userinfo"),
            ('{"https://user@api.foo.com": 5.00}', "userinfo"),
            ('{"https://api.foo.com/x?y=1": 5.00}', "query or fragment"),
            ('{"https://api.foo.com/x?": 5.00}', "query or fragment"),
            ('{"https://api.foo.com/x#frag": 5.00}', "query or fragment"),
            ('{"https://API.foo.com": 5.00}', "lower-case host"),
            ('{"https://api.foo.com:99999": 5.00}', "not a valid URL"),
            ('{"https://api.foo.com:0": 5.00}', "invalid port"),
        ],
    )
    def test_bad_key(self, monkeypatch, raw, match):
        with pytest.raises(ConfigurationError, match=match):
            _load(monkeypatch, raw)

    @pytest.mark.parametrize(
        ("raw", "match"),
        [
            ('{"https://api.foo.com": -1}', "finite and >= 0"),
            ('{"https://api.foo.com": 1e999}', "finite and >= 0"),
            ('{"https://api.foo.com": "nan"}', "must be a number"),
            ('{"https://api.foo.com": "1e400"}', "must be a number"),
            ('{"https://api.foo.com": " 5"}', "must be a number"),
            ('{"https://api.foo.com": true}', "must be a number"),
            ('{"https://api.foo.com": null}', "must be a number"),
            ('{"https://api.foo.com": [5]}', "must be a number"),
        ],
    )
    def test_bad_value(self, monkeypatch, raw, match):
        with pytest.raises(ConfigurationError, match=match):
            _load(monkeypatch, raw)

    @pytest.mark.parametrize(
        "raw",
        [
            "{not json",
            '{"https://api.foo.com": NaN}',
            '{"https://api.foo.com": Infinity}',
            '{"https://api.foo.com": 1, "https://api.foo.com": 9}',
        ],
    )
    def test_malformed_json(self, monkeypatch, raw):
        with pytest.raises(ConfigurationError, match="not valid JSON"):
            _load(monkeypatch, raw)

    @pytest.mark.parametrize("raw", ["[]", '"https://api.foo.com"', "5"])
    def test_not_an_object(self, monkeypatch, raw):
        with pytest.raises(ConfigurationError, match="JSON object"):
            _load(monkeypatch, raw)

    def test_one_bad_key_rejects_the_whole_config(self, monkeypatch):
        raw = '{"https://api.ok.com": 1.0, "api.bad.com": 2.0}'
        with pytest.raises(ConfigurationError, match="api.bad.com"):
            _load(monkeypatch, raw)

    def test_policy_config_propagates_the_refusal(self, monkeypatch):
        monkeypatch.setenv(ENV, '{"api.foo.com": 5.00}')
        with pytest.raises(ConfigurationError, match="refusing to start"):
            srv._policy_config_from_env()


class TestAccepted:
    def test_unset_and_blank_mean_no_caps(self, monkeypatch):
        assert srv._per_endpoint_from_env() == {}
        assert _load(monkeypatch, "  ") == {}
        assert _load(monkeypatch, "{}") == {}

    def test_valid_config(self, monkeypatch):
        raw = (
            '{"https://api.foo.com": 5, "https://api.bar.com:8443/v1/": 0.5, '
            '"http://localhost:8080": 0}'
        )
        assert _load(monkeypatch, raw) == {
            "https://api.foo.com": 5.0,
            "https://api.bar.com:8443/v1/": 0.5,
            "http://localhost:8080": 0.0,
        }

    @pytest.mark.anyio
    async def test_readme_example_caps_the_endpoint(self, monkeypatch):
        # The corrected README example must actually bind a paid URL.
        monkeypatch.setenv(ENV, '{"https://api.foo.com": 5.00}')
        monkeypatch.setattr(srv, "_POLICY", PolicyEngine(srv._policy_config_from_env()))
        ok = await check_payment_policy(resource_url="https://api.foo.com/x", amount_usd=4.00)
        over = await check_payment_policy(resource_url="https://api.foo.com/y", amount_usd=6.00)
        assert ok == {"allowed": True}
        assert over["allowed"] is False


def test_quoted_plain_decimal_cap_is_still_accepted(monkeypatch):
    """Configs written before 0.5.1 with quoted caps keep working."""
    assert _load(monkeypatch, '{"https://api.foo.com": "5.00"}') == {"https://api.foo.com": 5.0}
