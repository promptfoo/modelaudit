"""Integrity digests and their locations in model manifests."""

import json
from pathlib import Path

from modelaudit.scanners.base import CheckStatus, IssueSeverity
from modelaudit.scanners.manifest_scanner import ManifestScanner

# Digests of the empty byte string.
MD5 = "d41d8cd98f00b204e9800998ecf8427e"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SHA512 = (
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
)


def test_mixed_digest_checks_identify_the_actual_algorithm_and_key(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    config = {
        "model_type": "bert",
        "weights": [{"SHA256": MD5.upper()}, {"checksum": SHA1}],
        "digest": [SHA256, SHA512],
        "integrity": [None, True, 42, "", "abcd", "g" + MD5[1:]],
        "id": MD5,
    }
    path.write_text(json.dumps(config), encoding="utf-8")

    result = ManifestScanner().scan(str(path))

    checks = [check for check in result.checks if check.name == "Weak Hash Detection"]
    assert len(checks) == 4
    assert {check.details["key"]: (check.details["algorithm"], check.status) for check in checks} == {
        "weights[0].SHA256": ("MD5", CheckStatus.FAILED),
        "weights[1].checksum": ("SHA1", CheckStatus.FAILED),
        "digest[0]": ("SHA256", CheckStatus.PASSED),
        "digest[1]": ("SHA512", CheckStatus.PASSED),
    }
    for check in checks:
        assert check.location == str(path)
        if check.status == CheckStatus.FAILED:
            assert check.severity == IssueSeverity.WARNING
            assert check.why and "CWE-328" in check.why and "SHA256" in check.why


def test_manifest_integrity_keys_report_weak_hashes(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    keys = ["hash", "file_hash", "model_hash", "weight_hash", "integrity", "md5", "sha1", "sha512"]
    path.write_text(json.dumps(dict.fromkeys(keys, MD5)), encoding="utf-8")

    result = ManifestScanner().scan(str(path))

    failed = [
        check for check in result.checks if check.name == "Weak Hash Detection" and check.status == CheckStatus.FAILED
    ]
    assert sorted(check.details["key"] for check in failed) == sorted(keys)
