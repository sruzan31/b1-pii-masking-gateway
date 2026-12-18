"""Tests for Saffron Bank synthetic PII formats and Hinglish/emoji free-text scrubbing."""

from pathlib import Path

from src.classifier import DataClassifier
from src.masker import Masker
from src.policy_engine import PolicyEngine
from src.token_vault import EphemeralTokenVault

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


def _make_masker():
    pe = PolicyEngine(CONFIG_DIR)
    vault = EphemeralTokenVault(ttl_seconds=60)
    return pe, DataClassifier(pe), Masker(pe, vault)


def test_synthetic_formats_tagged_without_checksum_drop() -> None:
    _, clf, _ = _make_masker()
    # Misnamed column 'legacy_x' must still be caught by value patterns
    assert clf.classify_column("legacy_x", ["ABCDE0000F"]) == "PII_HIGH"
    assert clf.classify_column("legacy_x", ["1234 5678 9012"]) == "PII_HIGH"  # Verhoeff-failing Aadhaar
    assert clf.classify_column("legacy_x", ["999988887777"]) == "PII_HIGH"
    assert clf.classify_column("legacy_x", ["912-45-6789"]) == "PII_HIGH"  # 900-999 synthetic SSN
    assert clf.classify_column("legacy_x", ["4111-1111-1111-4242"]) == "PII_HIGH"
    assert clf.classify_column("legacy_x", ["+91-9000012345"]) == "PII_MODERATE"
    assert clf.classify_column("legacy_x", ["SAFF0001234"]) == "PII_MODERATE"


def test_free_text_hinglish_emoji_multiline_scrub() -> None:
    _, _, masker = _make_masker()
    raw = (
        "Sir mera card 4111-1111-1111-4242 block ho gaya 💳\n"
        "PAN ABCDE0000F, Aadhaar 1234 5678 9012, SSN 999-00-1234, "
        "UPI aarav@oksbi, IFSC SAFF0001234, phone 9999900001 🙏"
    )
    scrubbed = masker.scrub_free_text(raw)
    for secret in [
        "4111-1111-1111-4242",
        "ABCDE0000F",
        "1234 5678 9012",
        "999-00-1234",
        "aarav@oksbi",
        "SAFF0001234",
        "9999900001",
    ]:
        assert secret not in scrubbed
    assert "Sir mera card" in scrubbed
    assert "🙏" in scrubbed
