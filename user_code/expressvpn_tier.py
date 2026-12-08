#!/usr/bin/env python3
"""Evidence-based ExpressVPN plan-tier parsing.

This module intentionally performs no authentication and prints no credentials. It
parses already-obtained JSON or a subscription-receipt JWT payload.
"""

from __future__ import annotations

import argparse
import base64
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

ENTITLEMENT_TIER_NAMES = {
    0: "Freemium",
    1: "Basic",
    2: "Advanced",
    3: "Pro",
}

SDK_TIER_NAMES = {
    "TIER_BASIC": "Basic",
    "BASIC": "Basic",
    "TIER_PRO": "Pro",
    "PRO": "Pro",
    "TIER_ADVANCED": "Advanced",
    "ADVANCED": "Advanced",
    "TIER_FREEMIUM": "Freemium",
    "FREEMIUM": "Freemium",
}


@dataclass(frozen=True)
class TierResult:
    tier: str | None
    source: str
    authoritative: bool
    raw_value: int | str | None = None
    detail: str | None = None

    @property
    def found(self) -> bool:
        return self.tier is not None


def decode_jwt_payload(token: str) -> Mapping[str, Any]:
    """Decode a JWT payload without asserting that the token is trustworthy.

    This is parsing only. Callers must verify the JWT signature separately before
    making security decisions from its contents.
    """
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("expected a three-part JWT")
    encoded = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        value = json.loads(base64.urlsafe_b64decode(encoded))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid JWT payload") from exc
    if not isinstance(value, dict):
        raise ValueError("JWT payload must be a JSON object")
    return value


def _json_object(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError:
            return None
        return decoded if isinstance(decoded, Mapping) else None
    return None


def _entitlement_tier(record: Any, detail: str) -> TierResult | None:
    obj = _json_object(record)
    if obj is None:
        return None
    tier_entitlement = obj.get("xv.t")
    if not isinstance(tier_entitlement, Mapping):
        return None
    raw = tier_entitlement.get("t")
    # bool is an int subclass in Python but is not a valid app tier value.
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    tier = ENTITLEMENT_TIER_NAMES.get(raw)
    if tier is None:
        return TierResult(None, "xv.t.t", True, raw, f"unknown tier integer in {detail}")
    return TierResult(tier, "xv.t.t", True, raw, detail)


def _sdk_tier(value: Any, detail: str) -> TierResult | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().upper().replace("-", "_").replace(" ", "_")
    if normalized in {"TIER_UNSPECIFIED", "UNSPECIFIED"}:
        return TierResult(None, "subscription.tier", True, value, f"unspecified tier in {detail}")
    tier = SDK_TIER_NAMES.get(normalized)
    if tier is None:
        return None
    return TierResult(tier, "subscription.tier", True, value, detail)


def _unique(results: Iterable[TierResult], source: str) -> TierResult:
    found = [result for result in results if result.found]
    labels = {result.tier for result in found}
    if len(labels) == 1:
        first = found[0]
        return TierResult(first.tier, first.source, first.authoritative, first.raw_value, first.detail)
    if len(labels) > 1:
        return TierResult(
            None,
            source,
            False,
            detail="multiple tiers found; provide subscription_id to disambiguate",
        )
    return TierResult(None, source, False, detail="no recognized tier field")


def _records_container(payload: Mapping[str, Any]) -> Mapping[str, Any] | None:
    entitlements = payload.get("entitlements")
    if isinstance(entitlements, Mapping):
        return entitlements
    # Also accept the exact Map<String, String> shape returned by
    # Subscriptions.getAllEntitlements().
    if "xv.t" not in payload and any(_json_object(v) is not None for v in payload.values()):
        return payload
    return None


def _detect_entitlements(
    payload: Mapping[str, Any], subscription_id: str | None
) -> TierResult | None:
    direct = _entitlement_tier(payload, "entitlement object")
    if direct is not None:
        return direct

    records = _records_container(payload)
    if records is None:
        return None

    # A receipt may expose one entitlement object directly under "entitlements".
    direct = _entitlement_tier(records, "receipt entitlements")
    if direct is not None:
        return direct

    if subscription_id is not None:
        if subscription_id in records:
            exact = _entitlement_tier(records[subscription_id], f"subscription {subscription_id}")
            if exact is not None:
                return exact

        # This reproduces the app's narrow fallback: only tier 0 plus xv.vpn is
        # accepted when an exact subscription lookup does not yield a tier.
        for record_id, raw_record in records.items():
            obj = _json_object(raw_record)
            candidate = _entitlement_tier(obj, f"fallback record {record_id}") if obj else None
            if candidate and candidate.raw_value == 0 and obj and obj.get("xv.vpn") is not None:
                return TierResult(
                    "Freemium",
                    "xv.t.t+fallback-xv.vpn",
                    True,
                    0,
                    f"app-compatible fallback from record {record_id}",
                )
        return TierResult(None, "xv.t.t", False, detail="subscription has no recognized tier")

    candidates = []
    for record_id, raw_record in records.items():
        candidate = _entitlement_tier(raw_record, f"subscription {record_id}")
        if candidate is not None:
            candidates.append(candidate)
    return _unique(candidates, "xv.t.t")


def _subscription_objects(payload: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    candidates: Any = None
    if isinstance(payload.get("subscription"), Mapping):
        candidates = [payload["subscription"]]
    elif isinstance(payload.get("subscriptions"), list):
        candidates = payload["subscriptions"]
    elif "tier" in payload:
        candidates = [payload]
    if candidates is None:
        return []
    return [value for value in candidates if isinstance(value, Mapping)]


def detect_tier(payload: Mapping[str, Any], subscription_id: str | None = None) -> TierResult:
    """Detect the plan tier using fields verified in ExpressVPN 13.1.0.

    The visible Android plan screen resolves ``xv.t.t`` from the entitlement map,
    so that path is checked first. The Kape SDK subscription model's first-class
    ``tier`` field is the secondary authoritative representation. Feature-bundle
    guesses are deliberately not used.
    """
    entitlement_result = _detect_entitlements(payload, subscription_id)
    if entitlement_result is not None and (
        entitlement_result.found or entitlement_result.detail != "no recognized tier field"
    ):
        return entitlement_result

    subscriptions = _subscription_objects(payload)
    if subscription_id is not None:
        subscriptions = [
            value
            for value in subscriptions
            if value.get("id") == subscription_id
            or value.get("subscriptionId") == subscription_id
            or value.get("subscription_id") == subscription_id
        ]
    sdk_results = [
        result
        for index, value in enumerate(subscriptions)
        if (result := _sdk_tier(value.get("tier"), f"subscription model {index}")) is not None
    ]
    if sdk_results:
        return _unique(sdk_results, "subscription.tier")

    if entitlement_result is not None:
        return entitlement_result
    return TierResult(
        None,
        "none",
        False,
        detail="no authoritative xv.t.t or subscription.tier value found",
    )


def _load_input(path: str) -> Mapping[str, Any]:
    text = Path(path).read_text(encoding="utf-8") if path != "-" else __import__("sys").stdin.read()
    stripped = text.strip()
    value: Any = decode_jwt_payload(stripped) if stripped.count(".") == 2 and not stripped.startswith("{") else json.loads(stripped)
    if not isinstance(value, Mapping):
        raise ValueError("input must be a JSON object or JWT")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="JSON/JWT file, or - for stdin")
    parser.add_argument("--subscription-id", help="select one subscription from an entitlement map")
    parser.add_argument("--json", action="store_true", help="emit machine-readable result JSON")
    args = parser.parse_args()
    try:
        result = detect_tier(_load_input(args.input), args.subscription_id)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(asdict(result), sort_keys=True))
    elif result.found:
        print(result.tier)
    else:
        print(f"Unknown: {result.detail}")
    return 0 if result.found else 2


if __name__ == "__main__":
    raise SystemExit(main())
