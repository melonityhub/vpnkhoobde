#!/usr/bin/env python3
"""ExpressVPN plan probe v2 with evidence-based tier detection.

Unlike the original probe, this version checks every returned receipt, reports
both ``xv.t.t`` and SDK-style ``tier`` fields, correlates subscription records,
and never infers a plan from feature bundles.

Safe offline examples:
    python3 user_code/probev2.py --input receipt.jwt
    python3 user_code/probev2.py --input claims.json --show-json

Online examples (single authorized account only):
    EXPRESSVPN_ACCESS_TOKEN='...' python3 user_code/probev2.py --access-token-env EXPRESSVPN_ACCESS_TOKEN
    python3 user_code/probev2.py account@example.com --certificate cert.der

The online email flow prompts for the password unless a legacy positional
password is supplied. Command-line passwords are supported only for compatibility
with probe.py and are discouraged because process listings and shell history can
expose them. Bulk/combo-file checking is intentionally not supported.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import importlib.util
import json
import os
import sys
import time
import types
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

# Prefer the exact parser copied beside probev2.py so the two files can be used
# as a standalone Windows folder. Fall back to the repository layout for
# development checkouts.
SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
for import_path in (SCRIPT_DIR, REPO_ROOT):
    if str(import_path) not in sys.path:
        sys.path.insert(0, str(import_path))

try:
    from expressvpn_tier import decode_jwt_payload, detect_tier  # type: ignore[import-not-found]
except ModuleNotFoundError:
    from src.expressvpn_tier import decode_jwt_payload, detect_tier  # noqa: E402

SRS_URL = "https://cp.expressapisv2.net/srs2/subscription_receipts"
REDACTED = "<redacted>"
SENSITIVE_KEY_PARTS = (
    "access_token",
    "refresh_token",
    "password",
    "authorization",
    "credential",
    "ovpn_",
    "pptp_",
    "email",
)
IDENTIFIER_KEYS = {
    "sub",
    "subscription_id",
    "subscriptionid",
    "customerid",
    "customer_id",
    "user_id",
}


def _b64url_json(value: str) -> Mapping[str, Any]:
    encoded = value + "=" * (-len(value) % 4)
    decoded = json.loads(base64.urlsafe_b64decode(encoded))
    if not isinstance(decoded, Mapping):
        raise ValueError("JWT section is not an object")
    return decoded


def _mask_identifier(value: Any, show_identifiers: bool) -> Any:
    if show_identifiers or not isinstance(value, str) or len(value) < 9:
        return value if show_identifiers else REDACTED
    return f"{value[:4]}…{value[-4:]}"


def redact(value: Any, show_identifiers: bool = False, key: str = "") -> Any:
    """Recursively redact credentials and account identifiers from diagnostics."""
    lowered = key.lower()
    if any(part in lowered for part in SENSITIVE_KEY_PARTS):
        return REDACTED
    if lowered in IDENTIFIER_KEYS:
        return _mask_identifier(value, show_identifiers)
    if isinstance(value, Mapping):
        return {
            str(child_key): redact(child_value, show_identifiers, str(child_key))
            for child_key, child_value in value.items()
        }
    if isinstance(value, list):
        return [redact(item, show_identifiers, key) for item in value]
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


def _find_named_fields(value: Any, wanted: str, path: str = "$") -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            child_path = f"{path}.{key}"
            if key == wanted:
                found.append({"path": child_path, "value": child})
            found.extend(_find_named_fields(child, wanted, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found.extend(_find_named_fields(child, wanted, f"{path}[{index}]"))
    return found


def _timestamp_check(claims: Mapping[str, Any], name: str, now: int) -> dict[str, Any]:
    raw = claims.get(name)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return {"present": raw is not None, "value": raw, "valid_type": False}
    rendered = datetime.fromtimestamp(raw, timezone.utc).isoformat()
    result: dict[str, Any] = {"present": True, "value": raw, "utc": rendered, "valid_type": True}
    if name == "exp":
        result["not_expired"] = raw > now
    elif name == "nbf":
        result["active"] = raw <= now
    return result


def _entitlement_records(claims: Mapping[str, Any]) -> list[tuple[str | None, Mapping[str, Any]]]:
    entitlements = claims.get("entitlements")
    if not isinstance(entitlements, Mapping):
        entitlements = claims if "xv.t" in claims else None
    if not isinstance(entitlements, Mapping):
        return []

    # Direct receipt entitlement object.
    if "xv.t" in entitlements or "xv.vpn" in entitlements:
        return [(None, entitlements)]

    records: list[tuple[str | None, Mapping[str, Any]]] = []
    for record_id, raw_record in entitlements.items():
        record = _json_object(raw_record)
        if record is not None:
            records.append((str(record_id), record))
    return records


def analyze_claims(
    claims: Mapping[str, Any],
    *,
    header: Mapping[str, Any] | None = None,
    show_identifiers: bool = False,
    show_json: bool = False,
) -> dict[str, Any]:
    """Build a complete, sanitized diagnostic report for one receipt payload."""
    now = int(time.time())
    overall = detect_tier(claims)
    records = []
    for record_id, record in _entitlement_records(claims):
        exact = detect_tier(record)
        xv_t = record.get("xv.t")
        raw_xv_t_t = xv_t.get("t") if isinstance(xv_t, Mapping) else None
        records.append(
            {
                "subscription_id": _mask_identifier(record_id, show_identifiers) if record_id else None,
                "entitlement_keys": sorted(str(key) for key in record.keys()),
                "xv.t": redact(xv_t, show_identifiers) if xv_t is not None else None,
                "xv.t.t": raw_xv_t_t,
                "tier_result": asdict(exact),
                "tier_fields": redact(_find_named_fields(record, "tier"), show_identifiers),
                "xv.vpn_present": record.get("xv.vpn") is not None,
            }
        )

    report: dict[str, Any] = {
        "tier_result": asdict(overall),
        "authoritative_fields": {
            "xv.t.t_values": [record["xv.t.t"] for record in records],
            "tier_fields": redact(_find_named_fields(claims, "tier"), show_identifiers),
        },
        "entitlement_records": records,
        "claim_keys": sorted(str(key) for key in claims.keys()),
        "jwt": {
            "header": redact(header, show_identifiers) if header is not None else None,
            "signature_verified": False,
            "signature_note": "payload decoding is not cryptographic signature verification",
            "exp": _timestamp_check(claims, "exp", now),
            "nbf": _timestamp_check(claims, "nbf", now),
            "iat": _timestamp_check(claims, "iat", now),
        },
    }
    if show_json:
        report["sanitized_claims"] = redact(claims, show_identifiers)
    return report


def analyze_jwt(token: str, **options: Any) -> dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("expected a three-part JWT")
    header = _b64url_json(parts[0])
    claims = decode_jwt_payload(token)
    return analyze_claims(claims, header=header, **options)


def _extract_receipt_items(response: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    items = response.get("srts")
    if not isinstance(items, list):
        # Be tolerant of SDK/model naming while remaining explicit in output.
        items = response.get("subscription_receipts")
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, Mapping)]


def fetch_receipts(access_token: str, timeout: float = 30.0) -> tuple[Mapping[str, Any], dict[str, Any]]:
    try:
        import requests
    except ImportError as exc:
        raise RuntimeError("online mode requires requests: python3 -m pip install requests") from exc

    response = requests.post(
        SRS_URL,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-Client-App-Version": "13.1.0",
            "X-Client-OS": "Android",
            "X-Client-Device-Model": "probev2",
        },
        json={},
        timeout=timeout,
    )
    metadata = {
        "url": SRS_URL,
        "status_code": response.status_code,
        "content_type": response.headers.get("content-type"),
        "ok": response.ok,
    }
    try:
        body = response.json()
    except ValueError as exc:
        raise RuntimeError(f"SRS returned non-JSON HTTP {response.status_code}") from exc
    if not isinstance(body, Mapping):
        raise RuntimeError("SRS response is not a JSON object")
    if not response.ok:
        safe_error = redact(body)
        raise RuntimeError(f"SRS HTTP {response.status_code}: {json.dumps(safe_error)}")
    return body, metadata


def _load_certificate_b64(path: str | None) -> str:
    env_value = os.environ.get("EXPRESSVPN_CERT_B64")
    if path:
        raw = Path(path).read_bytes()
        if b"-----BEGIN CERTIFICATE-----" in raw:
            text = raw.decode("ascii")
            return "".join(
                line.strip()
                for line in text.splitlines()
                if line and not line.startswith("-----")
            )
        # A textual base64 file is accepted; otherwise encode DER bytes.
        try:
            text = raw.decode("ascii").strip()
            base64.b64decode("".join(text.split()), validate=True)
            return text
        except (UnicodeDecodeError, ValueError):
            return base64.b64encode(raw).decode("ascii")
    if env_value:
        return env_value

    adjacent_main = Path(__file__).with_name("main.py")
    if adjacent_main.exists():
        spec = importlib.util.spec_from_file_location("probev2_local_main", adjacent_main)
        if spec is None or spec.loader is None:
            raise RuntimeError("could not load adjacent main.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        value = getattr(module, "CERT_B64", None)
        if isinstance(value, str) and value.strip():
            return value
    raise RuntimeError(
        "email login needs --certificate, EXPRESSVPN_CERT_B64, or an adjacent main.py containing CERT_B64"
    )


def _load_sibling_probe() -> types.ModuleType:
    """Load probe_original.py or probe.py from beside this script.

    Loading by path makes the standalone Windows layout independent of Python
    package names such as ``user_code``.
    """
    for filename in ("probe_original.py", "probe.py"):
        candidate = SCRIPT_DIR / filename
        if not candidate.is_file():
            continue
        spec = importlib.util.spec_from_file_location("probev2_legacy_probe", candidate)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if callable(getattr(module, "mobile_auth", None)):
            return module
    raise RuntimeError(
        "mobile login requires probe_original.py or probe.py beside probev2.py"
    )


def mobile_login(email: str, password: str, certificate: str | None) -> tuple[str, dict[str, Any]]:
    """Reuse the supplied probe's authorized single-account mobile login."""
    cert_b64 = _load_certificate_b64(certificate)
    shim = types.ModuleType("main")
    shim.CERT_B64 = cert_b64
    previous = sys.modules.get("main")
    sys.modules["main"] = shim
    try:
        original = _load_sibling_probe()
    finally:
        if previous is None:
            sys.modules.pop("main", None)
        else:
            sys.modules["main"] = previous
    token, credentials = original.mobile_auth(email, password)
    if not token or not isinstance(credentials, dict):
        raise RuntimeError("authentication failed; credentials, throttling, or the legacy auth flow may be invalid")
    return token, credentials


def _load_offline(path: str) -> tuple[Mapping[str, Any] | str, str]:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    stripped = text.strip()
    if stripped.count(".") == 2 and not stripped.startswith("{"):
        return stripped, "jwt"
    value = json.loads(stripped)
    if not isinstance(value, Mapping):
        raise ValueError("offline input must be a JSON object or JWT")
    return value, "json"


def _reports_from_srs(
    body: Mapping[str, Any], *, show_identifiers: bool, show_json: bool
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    reports: list[dict[str, Any]] = []
    item_metadata: list[dict[str, Any]] = []
    for index, item in enumerate(_extract_receipt_items(body)):
        token = item.get("srt")
        metadata = {key: value for key, value in item.items() if key != "srt"}
        item_metadata.append(
            {
                "index": index,
                "has_srt": isinstance(token, str) and bool(token),
                "metadata": redact(metadata, show_identifiers),
            }
        )
        if not isinstance(token, str) or not token:
            reports.append({"index": index, "error": "receipt item has no srt"})
            continue
        try:
            report = analyze_jwt(
                token,
                show_identifiers=show_identifiers,
                show_json=show_json,
            )
            report["index"] = index
            reports.append(report)
        except (ValueError, json.JSONDecodeError) as exc:
            reports.append({"index": index, "error": str(exc)})
    return reports, item_metadata


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("email", nargs="?", help="authorized account email; password is prompted")
    parser.add_argument(
        "legacy_password",
        nargs="?",
        help="legacy compatibility only; prefer the hidden password prompt",
    )
    parser.add_argument("--input", help="offline JSON/JWT file, or - for stdin")
    parser.add_argument(
        "--access-token-env",
        metavar="NAME",
        help="read an existing access token from environment variable NAME",
    )
    parser.add_argument("--certificate", help="DER, PEM, or base64 certificate for legacy mobile login")
    parser.add_argument("--timeout", type=float, default=30.0, help="network timeout in seconds")
    parser.add_argument("--show-json", action="store_true", help="include sanitized decoded claims")
    parser.add_argument(
        "--show-identifiers",
        action="store_true",
        help="do not mask subscription/customer IDs (credentials remain redacted)",
    )
    parser.add_argument("--compact", action="store_true", help="emit compact rather than indented JSON")
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    modes = sum(bool(value) for value in (args.input, args.access_token_env, args.email))
    if modes == 0:
        # Match probe.py: running without arguments starts an interactive
        # single-account check rather than showing an argparse error.
        args.email = input("Email    : ").strip()
        if not args.email:
            parser.error("email cannot be empty")
        modes = 1
    if modes != 1:
        parser.error("choose only one source: --input, --access-token-env, or email")

    output: dict[str, Any] = {
        "probe": "probev2",
        "mapping": {"0": "Freemium", "1": "Basic", "2": "Advanced", "3": "Pro"},
        "checks": {
            "feature_bundle_guessing": False,
            "jwt_signature_verified": False,
            "credentials_printed": False,
        },
    }

    try:
        if args.input:
            value, kind = _load_offline(args.input)
            output["mode"] = f"offline-{kind}"
            if kind == "jwt":
                output["receipts"] = [
                    analyze_jwt(
                        value,  # type: ignore[arg-type]
                        show_identifiers=args.show_identifiers,
                        show_json=args.show_json,
                    )
                ]
            else:
                assert isinstance(value, Mapping)
                # Accept either an SRS envelope or decoded claims/model JSON.
                if _extract_receipt_items(value):
                    reports, metadata = _reports_from_srs(
                        value,
                        show_identifiers=args.show_identifiers,
                        show_json=args.show_json,
                    )
                    output["receipt_items"] = metadata
                    output["receipts"] = reports
                else:
                    output["receipts"] = [
                        analyze_claims(
                            value,
                            show_identifiers=args.show_identifiers,
                            show_json=args.show_json,
                        )
                    ]
        else:
            if args.access_token_env:
                token = os.environ.get(args.access_token_env)
                if not token:
                    raise RuntimeError(f"environment variable {args.access_token_env!r} is empty")
                output["mode"] = "online-access-token"
                output["authentication"] = {"ok": True, "method": "existing access token"}
            else:
                password = args.legacy_password
                if password:
                    print(
                        "warning: command-line passwords may be visible; use the hidden prompt instead",
                        file=sys.stderr,
                    )
                else:
                    password = getpass.getpass("Password : ")
                token, credentials = mobile_login(args.email, password, args.certificate)
                output["mode"] = "online-mobile-login"
                output["authentication"] = {
                    "ok": True,
                    "method": "legacy mobile credentials endpoint",
                    "credential_fields_received": sorted(credentials.keys()),
                    "credential_values": REDACTED,
                }
            body, http = fetch_receipts(token, args.timeout)
            reports, metadata = _reports_from_srs(
                body,
                show_identifiers=args.show_identifiers,
                show_json=args.show_json,
            )
            output["srs_http"] = http
            output["srs_response_keys"] = sorted(body.keys())
            output["receipt_items"] = metadata
            output["receipts"] = reports

        receipts = output.get("receipts", [])
        output["summary"] = {
            "receipt_count": len(receipts),
            "tiers": [
                report.get("tier_result", {}).get("tier")
                for report in receipts
                if isinstance(report, Mapping) and report.get("tier_result", {}).get("tier")
            ],
            "xv.t.t_values": [
                raw
                for report in receipts
                if isinstance(report, Mapping)
                for raw in report.get("authoritative_fields", {}).get("xv.t.t_values", [])
            ],
            "errors": [
                report.get("error")
                for report in receipts
                if isinstance(report, Mapping) and report.get("error")
            ],
        }
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        output["error"] = str(exc)
        print(json.dumps(output, ensure_ascii=False, indent=None if args.compact else 2))
        return 1

    print(json.dumps(output, ensure_ascii=False, indent=None if args.compact else 2))
    tiers = output["summary"]["tiers"]
    return 0 if tiers else 2


if __name__ == "__main__":
    raise SystemExit(main())
