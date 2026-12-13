"""Compatibility guard for the parent presidio-hardened-x402 release line."""

from __future__ import annotations

from importlib.metadata import version

from presidio_x402 import ArchTranslucencyAdapter, SLOPaymentBroker


def _minor_tuple(raw: str) -> tuple[int, int, int]:
    major, minor, patch = raw.split(".")[:3]
    return int(major), int(minor), int(patch)


def test_parent_library_is_within_supported_range():
    """The floor is 0.17.0: its canonical endpoint keys and refund-once spend handling
    back the policy tools, and its ``PIIFilter.unsupported_entities`` lets
    ``screen_payment_metadata`` refuse entities regex mode cannot detect. 0.15.0 was
    the first parent that ships ``presidio_x402.gate``, which the server uses for
    gate-certificate parents. It is on the parent's Python 3.11 line
    (this package requires 3.11 too). Signed decision records also need 0.13.0's
    NOT_EVALUATED control verdict, and the
    0.11.1 fix below stays a floor.

    0.11.1 is the release in which ``PIIFilter`` stopped missing percent-encoded
    PII. ``screen_payment_metadata`` scans ``resource_url``, which is by
    construction a URL and so the most likely place for an address to arrive
    percent-encoded — an earlier parent hands agents a filter with a known
    bypass. Do not lower this floor.
    """
    parent_version = _minor_tuple(version("presidio-hardened-x402"))
    assert (0, 17, 0) <= parent_version < (0, 18, 0)


def test_parent_symbols_are_importable():
    assert ArchTranslucencyAdapter is not None
    assert SLOPaymentBroker is not None
