#!/usr/bin/env python3
"""Standalone, offline ExpressVPN account-export report generator.

This tool does not authenticate accounts, send network requests, validate lists
of credentials, or generate/harvest VPN credentials. It analyzes authorized
JSON exports already present on disk and creates a dynamic CSV report.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = SCRIPT_DIR / "config.default.json"
REDACTED = "<redacted>"


class InputCancelled(Exception):
    """Raised when the operator cancels an interactive prompt with Ctrl+C."""

DEFAULT_DESCRIPTIONS = {
    "source_file": "Local authorized export that produced this row",
    "source_index": "Record index inside the source export",
    "final_plan_type": "Final plan selected by configured evidence precedence",
    "final_plan_source": "Evidence method used for final plan",
    "final_plan_detail": "Conflict, fallback, or selection explanation",
    "days_left": "Calculated remaining whole days; descending sort key",
    "expires_at": "Best detected expiration/current-term-end timestamp",
    "status": "Best detected subscription/account status",
    "device_count": "Best detected VPN device/simultaneous-connection count",
    "auto_renew": "Best detected automatic-renewal value",
    "payment_method": "Best detected payment/source value",
    "tier_xv_t_t_raw": "All raw authoritative xv.t.t integer values",
    "tier_xv_t_t_mapped": "Plan labels mapped from xv.t.t",
    "tier_xv_t_t_paths": "JSON paths containing xv.t.t evidence",
    "tier_sdk_raw": "All raw SDK subscription tier values",
    "tier_sdk_mapped": "Plan labels mapped from subscription.tier",
    "tier_sdk_paths": "JSON paths containing SDK tier evidence",
    "tier_explicit_plan_raw": "Explicit plan/plan_type/product values",
    "tier_explicit_plan_mapped": "Normalized explicit plan labels",
    "tier_explicit_plan_paths": "JSON paths containing explicit plan fields",
    "tier_feature_keys": "Feature entitlement keys used only by legacy fallback",
    "tier_feature_mapped": "Non-authoritative legacy feature heuristic",
    "tier_feature_detail": "Reason for legacy heuristic result",
    "entitlement_keys": "All discovered entitlement names",
    "entitlement_record_count": "Number of entitlement records inspected",
    "tier_conflict": "Whether authoritative methods disagree",
    "dynamic_field_count": "Number of flattened fields discovered in this record",
}

CORE_COLUMNS = [
    "source_file",
    "source_index",
    "final_plan_type",
    "final_plan_source",
    "final_plan_detail",
    "days_left",
    "expires_at",
    "status",
    "device_count",
    "auto_renew",
    "payment_method",
    "tier_xv_t_t_raw",
    "tier_xv_t_t_mapped",
    "tier_xv_t_t_paths",
    "tier_sdk_raw",
    "tier_sdk_mapped",
    "tier_sdk_paths",
    "tier_explicit_plan_raw",
    "tier_explicit_plan_mapped",
    "tier_explicit_plan_paths",
    "tier_feature_mapped",
    "tier_feature_detail",
    "tier_feature_keys",
    "tier_conflict",
    "entitlement_record_count",
    "entitlement_keys",
    "dynamic_field_count",
]

DATE_NAMES = {
    "expire_date",
    "expires_at",
    "expiration_date",
    "expirationdate",
    "currenttermend",
    "current_term_end",
    "subscription_end",
    "end_date",
    "exp",
}
DEVICE_NAMES = {
    "device_count",
    "devices",
    "max_devices",
    "simultaneous_connections",
    "simultaneousconnections",
    "c",
}
STATUS_NAMES = {"status", "subscription_status", "subscriptionstatus"}
AUTO_RENEW_NAMES = {"auto_renew", "autorenew", "auto_bill", "autobill"}
PAYMENT_NAMES = {"payment_method", "paymentmethod", "source", "provider"}
EXPLICIT_PLAN_NAMES = {"plan", "plan_type", "plantype", "product", "product_name"}
IDENTIFIER_NAMES = {
    "email",
    "user_id",
    "customer_id",
    "customerid",
    "subscription_id",
    "subscriptionid",
    "sub",
}


@dataclass(frozen=True)
class Evidence:
    raw: list[Any]
    mapped: list[str]
    paths: list[str]


def load_config(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError("configuration must be a JSON object")
    required = {
        "input_list_dir",
        "default_input_list",
        "output_dir",
        "tier_precedence",
        "entitlement_integer_mapping",
        "sdk_tier_mapping",
    }
    missing = sorted(required - value.keys())
    if missing:
        raise ValueError(f"configuration is missing: {', '.join(missing)}")
    return value


def json_object(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError:
            return None
        return decoded if isinstance(decoded, Mapping) else None
    return None


def walk(value: Any, path: str = "$") -> Iterable[tuple[str, str, Any]]:
    if isinstance(value, Mapping):
        for key, child in value.items():
            child_path = f"{path}.{key}"
            yield child_path, str(key), child
            yield from walk(child, child_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk(child, f"{path}[{index}]")


def normalize_key(value: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "", value.lower())


def unique(values: Iterable[Any]) -> list[Any]:
    result: list[Any] = []
    seen: set[str] = set()
    for value in values:
        marker = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
        if marker not in seen:
            seen.add(marker)
            result.append(value)
    return result


def join_values(values: Iterable[Any]) -> str:
    return " | ".join(
        json.dumps(value, ensure_ascii=False, sort_keys=True) if isinstance(value, (dict, list)) else str(value)
        for value in unique(values)
    )


def normalize_plan(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = re.sub(r"[^A-Z0-9]+", "_", value.strip().upper()).strip("_")
    aliases = {
        "BASIC": "Basic",
        "TIER_BASIC": "Basic",
        "ADVANCED": "Advanced",
        "TIER_ADVANCED": "Advanced",
        "PRO": "Pro",
        "EXPRESS_PRO": "Pro",
        "TIER_PRO": "Pro",
        "FREEMIUM": "Freemium",
        "FREE": "Freemium",
        "TIER_FREEMIUM": "Freemium",
        "TRIAL": "Trial",
        "LIMITED": "Limited",
    }
    return aliases.get(normalized)


def entitlement_records(payload: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    containers: list[tuple[str, Mapping[str, Any]]] = []
    for path, key, value in walk(payload):
        if key != "entitlements" or not isinstance(value, Mapping):
            continue
        if "xv.t" in value or "xv.vpn" in value:
            containers.append((path, value))
            continue
        for record_id, raw in value.items():
            record = json_object(raw)
            if record is not None:
                containers.append((f"{path}.{record_id}", record))
    if "xv.t" in payload or "xv.vpn" in payload:
        containers.append(("$", payload))
    deduplicated: list[tuple[str, Mapping[str, Any]]] = []
    seen: set[str] = set()
    for path, record in containers:
        marker = f"{path}:{json.dumps(record, sort_keys=True, default=str)}"
        if marker not in seen:
            seen.add(marker)
            deduplicated.append((path, record))
    return deduplicated


def xv_t_evidence(payload: Mapping[str, Any], config: Mapping[str, Any]) -> Evidence:
    raw_values: list[Any] = []
    mapped: list[str] = []
    paths: list[str] = []
    mapping = config["entitlement_integer_mapping"]
    records = entitlement_records(payload)
    # Also search direct xv.t objects in case the surrounding shape changed.
    candidates = [(f"{path}.xv.t", record.get("xv.t")) for path, record in records]
    candidates.extend((path, value) for path, key, value in walk(payload) if key == "xv.t")
    for path, value in candidates:
        if not isinstance(value, Mapping) or "t" not in value:
            continue
        raw = value.get("t")
        if isinstance(raw, bool) or not isinstance(raw, int):
            continue
        raw_values.append(raw)
        paths.append(f"{path}.t")
        label = mapping.get(str(raw))
        if label:
            mapped.append(str(label))
    return Evidence(unique(raw_values), unique(mapped), unique(paths))


def sdk_tier_evidence(payload: Mapping[str, Any], config: Mapping[str, Any]) -> Evidence:
    raw_values: list[Any] = []
    mapped: list[str] = []
    paths: list[str] = []
    mapping = {str(key).upper(): str(value) for key, value in config["sdk_tier_mapping"].items()}
    for path, key, value in walk(payload):
        if key != "tier" or not isinstance(value, str):
            continue
        raw_values.append(value)
        paths.append(path)
        normalized = re.sub(r"[^A-Z0-9]+", "_", value.strip().upper()).strip("_")
        label = mapping.get(normalized)
        if label:
            mapped.append(label)
    return Evidence(unique(raw_values), unique(mapped), unique(paths))


def explicit_plan_evidence(payload: Mapping[str, Any]) -> Evidence:
    raw_values: list[Any] = []
    mapped: list[str] = []
    paths: list[str] = []
    for path, key, value in walk(payload):
        if normalize_key(key) not in EXPLICIT_PLAN_NAMES or not isinstance(value, (str, int)):
            continue
        raw_values.append(value)
        paths.append(path)
        label = normalize_plan(value)
        if label:
            mapped.append(label)
    return Evidence(unique(raw_values), unique(mapped), unique(paths))


def feature_heuristic(payload: Mapping[str, Any]) -> tuple[str | None, str, list[str]]:
    keys: set[str] = set()
    for _, record in entitlement_records(payload):
        keys.update(str(key) for key in record.keys())
    if any(key == "xv.dip" or key.startswith("xv.dip.") for key in keys) or keys.intersection(
        {"xv.dr", "xv.data_removal", "xv.ai"}
    ):
        return "Pro", "legacy non-authoritative Pro feature combination", sorted(keys)
    if "xv.blk.trks" in keys and "xv.keys" in keys:
        return "Advanced", "legacy non-authoritative tracker+keys combination", sorted(keys)
    if keys.intersection({"xv.blk.mal", "xv.blk.ads", "xv.blk.adlt"}):
        return "Basic", "legacy non-authoritative blocker combination", sorted(keys)
    if "xv.vpn" in keys:
        return "Limited", "VPN entitlement only; no authoritative tier", sorted(keys)
    return None, "no feature heuristic matched", sorted(keys)


def choose_final_plan(
    config: Mapping[str, Any], methods: Mapping[str, list[str]]
) -> tuple[str, str, str, bool]:
    authoritative_labels = set(methods.get("xv.t.t", [])) | set(methods.get("subscription.tier", []))
    conflict = len(authoritative_labels) > 1
    for method in config["tier_precedence"]:
        labels = unique(methods.get(str(method), []))
        if len(labels) == 1:
            detail = "selected by configured precedence"
            if conflict:
                detail += "; authoritative methods disagree"
            return labels[0], str(method), detail, conflict
        if len(labels) > 1:
            return "Unknown", str(method), "multiple conflicting values in highest available method", True
    return "Unknown", "none", "no recognized tier evidence", conflict


def parse_datetime_value(value: Any) -> datetime | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        # Accept Unix seconds and milliseconds.
        timestamp = float(value)
        if timestamp > 10_000_000_000:
            timestamp /= 1000
        try:
            return datetime.fromtimestamp(timestamp, timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d/%m/%Y"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def best_named_value(payload: Mapping[str, Any], names: set[str]) -> Any:
    for _, key, value in walk(payload):
        if normalize_key(key) in names and value not in (None, "", [], {}):
            return value
    return ""


def expiration(payload: Mapping[str, Any]) -> tuple[str, int]:
    candidates: list[datetime] = []
    for _, key, value in walk(payload):
        if normalize_key(key) in DATE_NAMES:
            parsed = parse_datetime_value(value)
            if parsed is not None:
                candidates.append(parsed)
    if not candidates:
        return "", -1
    chosen = max(candidates)
    days = int((chosen - datetime.now(timezone.utc)).total_seconds() // 86400)
    return chosen.isoformat(), days


def device_count(payload: Mapping[str, Any]) -> Any:
    # Prefer the app's xv.vpn.c field.
    for _, record in entitlement_records(payload):
        vpn = record.get("xv.vpn")
        if isinstance(vpn, Mapping):
            value = vpn.get("c")
            if isinstance(value, int) and not isinstance(value, bool):
                return value
    for _, key, value in walk(payload):
        if normalize_key(key) in DEVICE_NAMES and isinstance(value, int) and not isinstance(value, bool):
            return value
    return ""


def is_sensitive(path: str, config: Mapping[str, Any]) -> bool:
    lowered = path.lower()
    return any(str(part).lower() in lowered for part in config.get("sensitive_key_fragments", []))


def mask_identifier(value: Any) -> str:
    text = str(value)
    if len(text) < 9:
        return REDACTED
    return f"{text[:3]}…{text[-3:]}"


def flatten_dynamic(
    value: Any,
    config: Mapping[str, Any],
    path: str = "raw",
    output: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if output is None:
        output = {}
    if isinstance(value, Mapping):
        for key, child in value.items():
            flatten_dynamic(child, config, f"{path}.{key}", output)
    elif isinstance(value, list):
        if all(not isinstance(item, (Mapping, list)) for item in value):
            output[path] = join_values(value)
        else:
            for index, child in enumerate(value):
                flatten_dynamic(child, config, f"{path}[{index}]", output)
    elif isinstance(value, str) and (decoded := json_object(value)) is not None:
        # Serialized entitlement records are flattened structurally so nested
        # sensitive keys are still redacted by their actual names.
        flatten_dynamic(decoded, config, path, output)
    else:
        leaf = path.rsplit(".", 1)[-1].lower()
        if config.get("redact_sensitive_values", True) and is_sensitive(path, config):
            output[path] = REDACTED
        elif config.get("mask_identifiers", True) and leaf in IDENTIFIER_NAMES:
            output[path] = mask_identifier(value)
        else:
            output[path] = value
    return output


def analyze_record(
    payload: Mapping[str, Any], source_file: str, source_index: int, config: Mapping[str, Any]
) -> dict[str, Any]:
    xv = xv_t_evidence(payload, config)
    sdk = sdk_tier_evidence(payload, config)
    explicit = explicit_plan_evidence(payload)
    feature_label, feature_detail, feature_keys = feature_heuristic(payload)
    methods = {
        "xv.t.t": xv.mapped,
        "subscription.tier": sdk.mapped,
        "explicit_plan": explicit.mapped,
        "legacy_feature_heuristic": [feature_label] if feature_label else [],
    }
    final, source, detail, conflict = choose_final_plan(config, methods)
    expires_at, days_left = expiration(payload)
    records = entitlement_records(payload)
    entitlement_keys = sorted({str(key) for _, record in records for key in record.keys()})
    dynamic = flatten_dynamic(payload, config) if config.get("include_dynamic_fields", True) else {}

    row: dict[str, Any] = {
        "source_file": source_file,
        "source_index": source_index,
        "final_plan_type": final,
        "final_plan_source": source,
        "final_plan_detail": detail,
        "days_left": days_left,
        "expires_at": expires_at,
        "status": best_named_value(payload, STATUS_NAMES),
        "device_count": device_count(payload),
        "auto_renew": best_named_value(payload, AUTO_RENEW_NAMES),
        "payment_method": best_named_value(payload, PAYMENT_NAMES),
        "tier_xv_t_t_raw": join_values(xv.raw),
        "tier_xv_t_t_mapped": join_values(xv.mapped),
        "tier_xv_t_t_paths": join_values(xv.paths),
        "tier_sdk_raw": join_values(sdk.raw),
        "tier_sdk_mapped": join_values(sdk.mapped),
        "tier_sdk_paths": join_values(sdk.paths),
        "tier_explicit_plan_raw": join_values(explicit.raw),
        "tier_explicit_plan_mapped": join_values(explicit.mapped),
        "tier_explicit_plan_paths": join_values(explicit.paths),
        "tier_feature_mapped": feature_label or "",
        "tier_feature_detail": feature_detail,
        "tier_feature_keys": join_values(feature_keys),
        "tier_conflict": conflict,
        "entitlement_record_count": len(records),
        "entitlement_keys": join_values(entitlement_keys),
        "dynamic_field_count": len(dynamic),
    }
    row.update(dynamic)
    if config.get("include_sanitized_raw_json", False):
        row["sanitized_raw_json"] = json.dumps(dynamic, ensure_ascii=False, sort_keys=True)
    return row


def parse_export(path: Path) -> list[Mapping[str, Any]]:
    text = path.read_text(encoding="utf-8-sig").strip()
    if not text:
        return []
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        records: list[Mapping[str, Any]] = []
        for line_number, line in enumerate(text.splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: invalid JSON") from exc
            if not isinstance(item, Mapping):
                raise ValueError(f"{path}:{line_number}: JSONL record must be an object")
            records.append(item)
        return records
    if isinstance(value, Mapping):
        return [value]
    if isinstance(value, list) and all(isinstance(item, Mapping) for item in value):
        return list(value)
    raise ValueError(f"{path}: expected a JSON object, array of objects, or JSONL")


def looks_like_credential_line(line: str) -> bool:
    """Recognize main.py combo formats without retaining or printing secrets."""
    lowered = line.lstrip().lower()
    if re.match(r"^(?:\d+\s*[.)\-:]\s*)?(?:email|user|username|login|pass|password|passwd|pwd)\s*:", lowered):
        return True
    if ":" in line:
        left, _ = line.split(":", 1)
        if "@" in left and not any(separator in left for separator in ("/", "\\")):
            return True
    return False


def load_bank(bank_path: Path) -> list[tuple[str, Mapping[str, Any]]]:
    loaded: list[tuple[str, Mapping[str, Any]]] = []
    for line_number, raw_line in enumerate(bank_path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if looks_like_credential_line(line):
            raise ValueError(
                f"{bank_path}:{line_number}: credential/combo input detected; "
                "this offline analyzer accepts authorized JSON export paths or inline JSON only"
            )
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{bank_path}:{line_number}: invalid inline JSON") from exc
            if not isinstance(value, Mapping):
                raise ValueError(f"{bank_path}:{line_number}: inline JSON must be an object")
            loaded.append((f"{bank_path.name}:{line_number}", value))
            continue
        source = Path(line)
        if not source.is_absolute():
            source = (bank_path.parent / source).resolve()
        if not source.is_file():
            raise FileNotFoundError(f"{bank_path}:{line_number}: export not found: {source}")
        for record in parse_export(source):
            loaded.append((str(source), record))
    return loaded


def output_columns(rows: list[dict[str, Any]]) -> list[str]:
    dynamic = sorted({key for row in rows for key in row.keys()} - set(CORE_COLUMNS))
    return CORE_COLUMNS + dynamic


def write_csv(path: Path, rows: list[dict[str, Any]], config: Mapping[str, Any]) -> None:
    columns = output_columns(rows)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        if config.get("two_header_rows", True):
            writer.writerow([DEFAULT_DESCRIPTIONS.get(column, "Dynamic sanitized API field") for column in columns])
        writer.writerow(columns)
        for row in rows:
            writer.writerow([row.get(column, "") for column in columns])


def resolve_inside(base: Path, configured: str) -> Path:
    path = Path(configured)
    return path if path.is_absolute() else base / path


COLOR_RESET = "\033[0m"
COLOR_RED = "\033[31m"
COLOR_GREEN = "\033[32m"
COLOR_CYAN = "\033[36m"
COLOR_PURPLE = "\033[35m"
COLOR_BOLD = "\033[1m"
COLOR_DIM = "\033[2m"


def prompt_line(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        selected = input(f"{label}{suffix}: ").strip()
    except KeyboardInterrupt as exc:
        print()
        raise InputCancelled from exc
    except EOFError:
        selected = ""
    return selected or default


def banner() -> None:
    print(f"{COLOR_CYAN}{COLOR_BOLD}", end="")
    print("  ╔══════════════════════════════════════════════════╗")
    print("  ║   ExpressVPN Authorized Export Analyzer          ║")
    print(f"  ║   {COLOR_RESET}{COLOR_PURPLE}{'offline · tier-aware · dynamic CSV':<44}{COLOR_RESET}{COLOR_CYAN}{COLOR_BOLD}║")
    print("  ╚══════════════════════════════════════════════════╝")
    print(COLOR_RESET)


def print_menu() -> None:
    print(f"  {COLOR_CYAN}[1]{COLOR_RESET}  Analyze Single JSON Export")
    print(f"  {COLOR_CYAN}[2]{COLOR_RESET}  Analyze Export List")
    print(f"  {COLOR_CYAN}[3]{COLOR_RESET}  Show Configuration / Tier Mapping")
    print(f"  {COLOR_CYAN}[4]{COLOR_RESET}  Exit\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--input-list", help="filename inside configured list directory")
    parser.add_argument("--non-interactive", action="store_true", help="use default bank.txt without prompting")
    return parser


def write_report(
    exports: list[tuple[str, Mapping[str, Any]]],
    config: Mapping[str, Any],
    output_dir: Path,
    etc_dir: Path,
) -> Path:
    rows = [
        analyze_record(payload, source, index, config)
        for index, (source, payload) in enumerate(exports, 1)
    ]
    sort_key = str(config.get("sort_by", "days_left"))
    descending = bool(config.get("sort_descending", True))
    rows.sort(
        key=lambda row: (
            isinstance(row.get(sort_key), (int, float)),
            row.get(sort_key) if isinstance(row.get(sort_key), (int, float)) else -1,
        ),
        reverse=descending,
    )
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    prefix = str(config.get("output_filename_prefix", "accounts"))
    output_path = output_dir / f"{prefix}-{stamp}.csv"
    write_csv(output_path, rows, config)
    print(f"  {COLOR_GREEN}✔ Loaded records : {len(rows)}{COLOR_RESET}")
    print(f"  {COLOR_GREEN}✔ CSV output     : {output_path}{COLOR_RESET}")
    print(f"  Sorted by      : {sort_key} ({'descending' if descending else 'ascending'})")
    print(f"  Etc directory  : {etc_dir}")
    return output_path


def show_configuration(config: Mapping[str, Any], config_path: Path) -> None:
    print(f"{COLOR_BOLD}{COLOR_CYAN}  Configuration{COLOR_RESET}")
    print(f"  File            : {config_path}")
    print(f"  Default list    : {config['input_list_dir']}/{config['default_input_list']}")
    print(f"  Output          : {config['output_dir']}")
    print(f"  Sort            : {config.get('sort_by', 'days_left')} "
          f"({'descending' if config.get('sort_descending', True) else 'ascending'})")
    print(f"  Tier precedence : {' → '.join(config['tier_precedence'])}")
    print("  xv.t.t mapping  : " + ", ".join(
        f"{key}={value}" for key, value in config["entitlement_integer_mapping"].items()
    ))
    print(f"  Sensitive data  : {COLOR_GREEN}redacted{COLOR_RESET}")
    print(f"  Network access  : {COLOR_GREEN}disabled (offline exports only){COLOR_RESET}")


def run_single(
    config: Mapping[str, Any], output_dir: Path, etc_dir: Path
) -> int:
    selected = prompt_line("JSON export path")
    if not selected:
        print(f"{COLOR_RED}No export selected.{COLOR_RESET}")
        return 1
    source = Path(selected).expanduser().resolve()
    if not source.is_file():
        print(f"{COLOR_RED}Export not found: {source}{COLOR_RESET}")
        return 1
    exports = [(str(source), record) for record in parse_export(source)]
    write_report(exports, config, output_dir, etc_dir)
    return 0


def run_list(
    config: Mapping[str, Any], list_dir: Path, output_dir: Path, etc_dir: Path,
    selected: str | None = None,
) -> int:
    default_name = str(config["default_input_list"])
    selected = selected or prompt_line("Input list", default_name)
    bank_path = Path(selected)
    if not bank_path.is_absolute():
        bank_path = list_dir / bank_path
    if not bank_path.is_file():
        print(f"{COLOR_RED}Input list not found: {bank_path}{COLOR_RESET}")
        return 1
    write_report(load_bank(bank_path), config, output_dir, etc_dir)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config_path = args.config.resolve()
        config = load_config(config_path)
        base = config_path.parent
        list_dir = resolve_inside(base, str(config["input_list_dir"]))
        output_dir = resolve_inside(base, str(config["output_dir"]))
        etc_dir = resolve_inside(base, str(config.get("etc_dir", "etc")))
        list_dir.mkdir(parents=True, exist_ok=True)
        output_dir.mkdir(parents=True, exist_ok=True)
        etc_dir.mkdir(parents=True, exist_ok=True)

        if args.non_interactive or args.input_list:
            selected = args.input_list or str(config["default_input_list"])
            return run_list(config, list_dir, output_dir, etc_dir, selected)

        banner()
        while True:
            print_menu()
            try:
                choice = prompt_line("Choice")
            except InputCancelled:
                print(f"{COLOR_CYAN}Goodbye.{COLOR_RESET}")
                return 130
            print()
            try:
                if choice == "1":
                    run_single(config, output_dir, etc_dir)
                elif choice == "2":
                    run_list(config, list_dir, output_dir, etc_dir)
                elif choice == "3":
                    show_configuration(config, config_path)
                elif choice == "4":
                    print(f"{COLOR_CYAN}Goodbye.{COLOR_RESET}")
                    return 0
                else:
                    print(f"{COLOR_RED}Invalid choice.{COLOR_RESET}")
            except InputCancelled:
                print(f"{COLOR_DIM}Operation cancelled; returning to menu.{COLOR_RESET}")
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                print(f"{COLOR_RED}Error: {exc}{COLOR_RESET}")
            print()
    except InputCancelled:
        print(f"{COLOR_CYAN}Cancelled.{COLOR_RESET}")
        return 130
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"{COLOR_RED}Error: {exc}{COLOR_RESET}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
