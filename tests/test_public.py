"""Public smoke tests for encrypted assertion handling."""

from __future__ import annotations

from samlenc import (
    STATUS_SUCCESS,
    check_conditions,
    check_encrypted_assertion,
    map_attributes,
    parse_response,
)

ALG_OK = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
ALG_UNKNOWN = "urn:example:enc:cipher-unknown"
KEY_NAME = "rp-key"
POLICY = {
    "allowed_algorithms": [ALG_OK],
    "trusted_key_names": [KEY_NAME],
    "known_ids": ["_a1"],
}
NOT_BEFORE = 1767225600
NOT_AFTER = 1767229200


def encrypted_block(**overrides):
    node = {
        "@Id": "_ed1",
        "EncryptionMethod": {"@Algorithm": ALG_OK},
        "KeyInfo": {"KeyName": {"#text": KEY_NAME}},
        "CipherData": {"CipherValue": {"#text": "Zm9vYmFy"}},
        "Reference": {"@URI": "#_a1"},
    }
    node.update(overrides)
    return node


def conditions_node(audiences=("sp-1",)):
    return {
        "@NotBefore": "2026-01-01T00:00:00Z",
        "@NotAfter": "2026-01-01T01:00:00Z",
        "AudienceRestriction": {
            "Audience": [{"#text": item} for item in audiences]
        },
    }


def test_unknown_encryption_algorithm_is_refused():
    response = {
        "@ID": "_r1",
        "Issuer": {"#text": "https://idp.example.com"},
        "Status": {"StatusCode": {"@Value": STATUS_SUCCESS}},
        "EncryptedAssertion": [
            encrypted_block(EncryptionMethod={"@Algorithm": ALG_UNKNOWN})
        ],
    }

    parsed = parse_response(response)

    assert parsed["id"] == "_r1"
    assert parsed["status"] == STATUS_SUCCESS
    assert parsed["encrypted"][0]["@Id"] == "_ed1"
    assert check_encrypted_assertion(parsed["encrypted"][0], POLICY) == {
        "ok": False,
        "reason": "algorithm",
    }


def test_untrusted_key_name_is_refused():
    node = encrypted_block(KeyInfo={"KeyName": {"#text": "attacker-key"}})

    result = check_encrypted_assertion(node, POLICY)

    assert result["ok"] is False
    assert result["reason"] == "key-info"


def test_reference_outside_the_response_is_refused():
    node = encrypted_block(Reference={"@URI": "#_a9"})

    result = check_encrypted_assertion(node, POLICY)

    assert result["ok"] is False
    assert result["reason"] == "reference"


def test_attribute_names_are_matched_case_insensitively():
    attrs = [{"Name": "EMAIL", "Values": ["alice@example.com"]}]
    mapping = {"email": {"target": "email"}}

    assert map_attributes(attrs, mapping) == {"email": "alice@example.com"}


def test_not_before_boundary_is_inclusive():
    assertion = {
        "conditions": conditions_node(audiences=["sp-1"]),
        "trusted_audiences": ["sp-1"],
    }

    at_boundary = check_conditions(assertion, NOT_BEFORE)

    assert at_boundary["ok"] is True
    assert at_boundary["audiences"] == ["sp-1"]

    too_early = check_conditions(assertion, NOT_BEFORE - 1)

    assert too_early["ok"] is False
    assert too_early["reason"] == "not-before"