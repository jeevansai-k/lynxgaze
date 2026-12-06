from __future__ import annotations

from pathlib import Path

import pytest

from lynxgaze.classify import SeedError, classify, ensure_argv_safe, normalize
from lynxgaze.domain import SeedType


@pytest.mark.parametrize(
    ("raw", "expected_type", "expected_value"),
    [
        ("alice_01", SeedType.USERNAME, "alice_01"),
        ("@alice", SeedType.USERNAME, "alice"),
        ("Alice@Example.COM", SeedType.EMAIL, "Alice@example.com"),
        ("8.8.8.8", SeedType.IP, "8.8.8.8"),
        ("2001:DB8::1", SeedType.IP, "2001:db8::1"),
        ("+91 98765 43210", SeedType.PHONE, "+919876543210"),
        ("Example.COM.", SeedType.DOMAIN, "example.com"),
        ("münchen.de", SeedType.DOMAIN, "xn--mnchen-3ya.de"),
        ("https://Example.com/a?b=1", SeedType.URL, "https://example.com/a?b=1"),
        ("Ada  Lovelace", SeedType.NAME, "Ada Lovelace"),
    ],
)
def test_classify_detects_type(raw: str, expected_type: SeedType, expected_value: str) -> None:
    result = classify(raw)
    assert result.seed.type is expected_type
    assert result.seed.value == expected_value


def test_domain_like_value_reports_username_alternative() -> None:
    result = classify("example.com")
    assert result.seed.type is SeedType.DOMAIN
    assert SeedType.USERNAME in result.alternatives


def test_dotted_word_without_public_suffix_is_username() -> None:
    result = classify("john.doe")
    assert result.seed.type is SeedType.USERNAME


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "-rf", "--site=x", "a\x00b", "bad‮user", "x" * 600, "has space!"],
)
def test_classify_rejects_unsafe_or_unknown(raw: str) -> None:
    with pytest.raises(SeedError):
        classify(raw)


@pytest.mark.parametrize("raw", ["-x", "--output=/etc/passwd", "a\nb", "a\tb"])
def test_ensure_argv_safe_rejects_option_like_values(raw: str) -> None:
    with pytest.raises(SeedError):
        ensure_argv_safe(raw)


@pytest.mark.parametrize("raw", ["user{?}", "a b", ".hidden", "-lead", "x" * 65])
def test_username_rules(raw: str) -> None:
    with pytest.raises(SeedError):
        normalize(raw, SeedType.USERNAME)


def test_url_with_credentials_rejected() -> None:
    with pytest.raises(SeedError):
        normalize("https://user:pw@example.com/", SeedType.URL)


def test_phone_needs_region_without_country_code() -> None:
    with pytest.raises(SeedError):
        normalize("98765 43210", SeedType.PHONE)
    assert normalize("98765 43210", SeedType.PHONE, "IN").value == "+919876543210"


def test_image_detected_by_magic_bytes(tmp_path: Path) -> None:
    img = tmp_path / "photo.png"
    img.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    assert classify(str(img)).seed.type is SeedType.IMAGE
    not_img = tmp_path / "notes.txt"
    not_img.write_text("hello")
    with pytest.raises(SeedError):
        normalize(str(not_img), SeedType.IMAGE)


def test_overlong_names_are_refused_not_crashing() -> None:
    from lynxgaze.classify import SeedError, classify

    text = ("a" * 250 + "@" + "b." * 120 + "c")[:512]  # looks like a file name with a suffix
    with pytest.raises(SeedError):
        classify(text)


def test_web_classification_never_touches_local_files(tmp_path: Path) -> None:
    from lynxgaze.classify import SeedError, classify
    from lynxgaze.domain import SeedType

    image = tmp_path / "photo.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    assert classify(str(image)).seed.type is SeedType.IMAGE  # the CLI may use local files
    outcomes = []
    for candidate in (str(image), str(tmp_path / "missing.png")):
        try:
            outcomes.append(classify(candidate, local_files=False).seed.type)
        except SeedError as exc:
            outcomes.append(str(exc).replace(candidate, "<path>"))
    assert outcomes[0] == outcomes[1]  # an existing and a missing file look the same
