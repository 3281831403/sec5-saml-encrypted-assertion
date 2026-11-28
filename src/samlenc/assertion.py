"""Encrypted assertion handling for a SAML 2.0 service provider."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime

STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"


def _text(node):
    """Return the character data of an XML-like node."""
    if isinstance(node, str):
        return node.strip()
    if isinstance(node, Mapping):
        value = node.get("#text")
        if isinstance(value, str):
            return value.strip()
    return ""


def _as_list(node):
    """Return an XML-like node as a list of nodes."""
    if node is None:
        return []
    if isinstance(node, (list, tuple)):
        return list(node)
    return [node]


def _policy_list(value):
    """Coerce a policy collection into a tuple; strings never count as lists."""
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(value)
    return ()


def _reject(reason):
    """Return a rejection result."""
    return {"ok": False, "reason": reason}


def _parse_time(value):
    """Return an epoch second for an ISO-8601 timestamp."""
    text = _text(value) if not isinstance(value, str) else value.strip()
    if not text:
        raise ValueError("timestamp must be a non-empty string")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("timestamp is not ISO-8601") from exc
    if stamp.tzinfo is None:
        raise ValueError("timestamp must carry a zone")
    return int(stamp.timestamp())


def parse_response(xml_like_dict):
    """Normalize an XML-like response mapping into plain fields."""
    if not isinstance(xml_like_dict, Mapping):
        raise ValueError("response must be a mapping")

    response_id = _text(xml_like_dict.get("@ID"))
    if not response_id:
        raise ValueError("response is missing an ID")

    issuer = _text(xml_like_dict.get("Issuer"))

    status = ""
    status_node = xml_like_dict.get("Status")
    if isinstance(status_node, Mapping):
        code = status_node.get("StatusCode")
        if isinstance(code, Mapping):
            value = code.get("@Value")
            status = value.strip() if isinstance(value, str) else _text(code)
        else:
            status = _text(code)

    def collect(name):
        nodes = []
        for node in _as_list(xml_like_dict.get(name)):
            if not isinstance(node, Mapping):
                raise ValueError(name + " entries must be mappings")
            nodes.append(dict(node))
        return nodes

    return {
        "id": response_id,
        "issuer": issuer,
        "status": status,
        "assertions": collect("Assertion"),
        "encrypted": collect("EncryptedAssertion"),
    }


def check_encrypted_assertion(node, policy):
    """Check an EncryptedAssertion block before any decryption happens.

    The three checks run in a fixed order and each names its own rejection
    reason: algorithm, key-info, reference. Algorithms are accepted only from
    the policy allow-list -- an unknown algorithm is refused even if it is not
    on any known-weak list.
    """
    if not isinstance(node, Mapping):
        raise ValueError("encrypted assertion must be a mapping")
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")

    # 1. Encryption algorithm must be explicitly allowed by policy.
    method = node.get("EncryptionMethod")
    algorithm = method.get("@Algorithm") if isinstance(method, Mapping) else None
    allowed_algorithms = _policy_list(policy.get("allowed_algorithms"))
    if not isinstance(algorithm, str) or algorithm not in allowed_algorithms:
        return _reject("algorithm")

    # 2. The key name must be one of the trusted key names.
    key_info = node.get("KeyInfo")
    trusted_key_names = _policy_list(policy.get("trusted_key_names"))
    key_names = []
    if isinstance(key_info, Mapping):
        for key_name_node in _as_list(key_info.get("KeyName")):
            name = _text(key_name_node)
            if name:
                key_names.append(name)
    if not key_names or any(name not in trusted_key_names for name in key_names):
        return _reject("key-info")

    # 3. Every reference must start with '#' and point at an assertion ID that
    #    belongs to this response.
    known_ids = frozenset(_policy_list(policy.get("known_ids")))
    references = _as_list(node.get("Reference"))
    if not references:
        return _reject("reference")
    for reference in references:
        uri = reference.get("@URI") if isinstance(reference, Mapping) else None
        if (
            not isinstance(uri, str)
            or not uri.startswith("#")
            or uri[1:] not in known_ids
        ):
            return _reject("reference")

    return {"ok": True, "reason": None}


def _collect_attributes(node):
    """Collect attribute entries from every attribute statement."""
    collected = []
    for statement in _as_list(node.get("AttributeStatement")):
        if not isinstance(statement, Mapping):
            continue
        for attribute in _as_list(statement.get("Attribute")):
            if not isinstance(attribute, Mapping):
                continue
            values = [
                _text(item) for item in _as_list(attribute.get("AttributeValue"))
            ]
            collected.append({"Name": _text(attribute.get("@Name")), "Values": values})
    return collected


def _signature_covers_assertion(signature, expected_uri):
    """Return True only when a signature reference points at the assertion ID."""
    if not isinstance(signature, Mapping):
        return False
    signed_info = signature.get("SignedInfo")
    if not isinstance(signed_info, Mapping):
        return False
    references = _as_list(signed_info.get("Reference"))
    if not references:
        return False
    for reference in references:
        if not isinstance(reference, Mapping):
            return False
        if reference.get("@URI") != expected_uri:
            return False
    return True


def unwrap_assertion(decrypted, policy):
    """Validate a decrypted assertion and normalize its content."""
    if not isinstance(decrypted, Mapping):
        raise ValueError("decrypted assertion must be a mapping")
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")

    assertion_id = _text(decrypted.get("@ID"))
    if not assertion_id:
        raise ValueError("assertion is missing an ID")

    # A Signature element alone proves nothing: it must carry a reference that
    # covers the assertion body itself.
    signature = decrypted.get("Signature")
    if not _signature_covers_assertion(signature, "#" + assertion_id):
        return {"ok": False, "reason": "signature", "assertion": None}

    subject = decrypted.get("Subject")
    name_id_node = subject.get("NameID") if isinstance(subject, Mapping) else None
    name_id = _text(name_id_node)
    name_id_format = (
        name_id_node.get("@Format") if isinstance(name_id_node, Mapping) else None
    )
    allowed_formats = _policy_list(policy.get("allowed_name_id_formats"))
    if (
        not name_id
        or not isinstance(name_id_format, str)
        or name_id_format not in allowed_formats
    ):
        return {"ok": False, "reason": "name-id", "assertion": None}

    return {
        "ok": True,
        "reason": None,
        "assertion": {
            "id": assertion_id,
            "issuer": _text(decrypted.get("Issuer")),
            "name_id": name_id,
            "name_id_format": name_id_format,
            "attributes": _collect_attributes(decrypted),
            "conditions": decrypted.get("Conditions"),
            "trusted_audiences": list(_policy_list(policy.get("trusted_audiences"))),
        },
    }


def map_attributes(attrs, mapping):
    """Map SAML attribute entries onto application attribute names."""
    if not isinstance(attrs, Sequence) or isinstance(attrs, (str, bytes)):
        raise ValueError("attributes must be a sequence")
    if not isinstance(mapping, Mapping):
        raise ValueError("mapping must be a mapping")

    entries = []
    for entry in attrs:
        if not isinstance(entry, Mapping):
            raise ValueError("each attribute entry must be a mapping")
        name = entry.get("Name")
        values = entry.get("Values")
        if not isinstance(name, str) or not name:
            raise ValueError("each attribute entry needs a Name")
        if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
            raise ValueError("each attribute entry needs a Values sequence")
        entries.append((name, [str(value) for value in values]))

    result = {}
    for saml_name, spec in mapping.items():
        if not isinstance(saml_name, str) or not isinstance(spec, Mapping):
            raise ValueError("mapping entries must be name/description pairs")
        target = spec.get("target")
        if not isinstance(target, str) or not target:
            raise ValueError("each mapping entry needs a target")
        case_sensitive = bool(spec.get("case_sensitive"))

        # Walk the entries in input order so repeated attribute names merge all
        # of their values instead of a later occurrence overwriting an earlier
        # one.
        merged = []
        for name, values in entries:
            if case_sensitive:
                matched = name == saml_name
            else:
                matched = name.lower() == saml_name.lower()
            if matched:
                merged.extend(values)

        if not merged:
            if spec.get("required"):
                raise ValueError("missing attribute: " + target)
            continue
        if spec.get("multi"):
            result[target] = list(merged)
        else:
            if len(merged) != 1:
                raise ValueError("attribute is single valued: " + target)
            result[target] = merged[0]
    return result


def _restricted_audiences(conditions):
    """Return the audiences declared by a Conditions node."""
    declared = []
    for restriction in _as_list(conditions.get("AudienceRestriction")):
        if not isinstance(restriction, Mapping):
            continue
        for audience in _as_list(restriction.get("Audience")):
            value = _text(audience)
            if value:
                declared.append(value)
    return declared


def check_conditions(assertion, now):
    """Check the validity window and the audience set of an assertion."""
    if not isinstance(assertion, Mapping):
        raise ValueError("assertion must be a mapping")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")

    conditions = assertion.get("conditions")
    if not isinstance(conditions, Mapping):
        return {"ok": False, "reason": "conditions", "audiences": []}

    declared = _restricted_audiences(conditions)
    if not _text(conditions.get("@NotBefore")) or not _text(
        conditions.get("@NotAfter")
    ):
        return {"ok": False, "reason": "conditions", "audiences": declared}

    # A missing or unparseable window is a conditions failure, never an
    # exception that would tear down a whole batch.
    try:
        not_before = _parse_time(conditions.get("@NotBefore"))
        not_after = _parse_time(conditions.get("@NotAfter"))
    except ValueError:
        return {"ok": False, "reason": "conditions", "audiences": declared}

    # Closed interval: equality with either endpoint is still valid.
    if now < not_before:
        return {"ok": False, "reason": "not-before", "audiences": declared}
    if now > not_after:
        return {"ok": False, "reason": "not-after", "audiences": declared}

    trusted = assertion.get("trusted_audiences")
    if not isinstance(trusted, Sequence) or isinstance(trusted, (str, bytes)):
        raise ValueError("assertion must carry trusted_audiences")
    # The declared set must equal the trusted set exactly: a subset match or a
    # single matching audience is not enough.
    if set(declared) != set(trusted):
        return {"ok": False, "reason": "audience", "audiences": declared}

    return {"ok": True, "reason": None, "audiences": declared}


def batch_map(items):
    """Map several independent assertions and report one result per id.

    Every item carries its own assertion, policy, mapping and current time.
    A failure is reported only on that item's own result (with attributes left
    empty) and never interrupts the remaining items or leaks state into them.
    """
    if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        raise ValueError("items must be a sequence")

    results = {}
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError("each batch item must be a mapping")
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id:
            raise ValueError("each batch item needs an id")

        def fail(reason):
            results[item_id] = {
                "ok": False,
                "reason": reason,
                "attributes": None,
            }

        try:
            policy = item.get("policy", {})
            wrapped = unwrap_assertion(item.get("assertion"), policy)
            if not wrapped["ok"]:
                fail(wrapped["reason"])
                continue
            assertion = wrapped["assertion"]

            checked = check_conditions(assertion, item.get("now"))
            if not checked["ok"]:
                fail(checked["reason"])
                continue

            try:
                attributes = map_attributes(
                    assertion["attributes"], item.get("mapping", {})
                )
            except ValueError:
                fail("attribute")
                continue
        except (TypeError, ValueError):
            # Defensive: malformed item input fails only this item.
            fail("conditions")
            continue

        results[item_id] = {
            "ok": True,
            "reason": None,
            "attributes": attributes,
        }
    return results
