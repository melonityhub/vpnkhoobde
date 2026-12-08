import base64
import contextlib
import io
import json
from pathlib import Path
import unittest
from unittest import mock

from src.expressvpn_tier import decode_jwt_payload, detect_tier
import user_code.probev2 as probev2
from user_code.probev2 import analyze_claims, redact


class TierDetectionTests(unittest.TestCase):
    def test_verified_entitlement_integer_mapping(self):
        expected = {0: "Freemium", 1: "Basic", 2: "Advanced", 3: "Pro"}
        for value, label in expected.items():
            with self.subTest(value=value):
                result = detect_tier({"entitlements": {"xv.t": {"t": value}}})
                self.assertEqual(label, result.tier)
                self.assertEqual("xv.t.t", result.source)
                self.assertTrue(result.authoritative)

    def test_subscription_id_selects_serialized_entitlement_record(self):
        payload = {
            "sub-basic": json.dumps({"xv.t": {"t": 1}, "xv.vpn": {"c": 5}}),
            "sub-pro": json.dumps({"xv.t": {"t": 3}, "xv.vpn": {"c": 14}}),
        }
        self.assertEqual("Pro", detect_tier(payload, "sub-pro").tier)

    def test_multiple_records_require_subscription_id(self):
        payload = {
            "one": json.dumps({"xv.t": {"t": 1}}),
            "two": json.dumps({"xv.t": {"t": 2}}),
        }
        result = detect_tier(payload)
        self.assertIsNone(result.tier)
        self.assertIn("multiple tiers", result.detail)

    def test_app_freemium_fallback_requires_vpn(self):
        payload = {
            "other": json.dumps({"xv.t": {"t": 0}, "xv.vpn": {"c": 1}}),
        }
        result = detect_tier(payload, "missing")
        self.assertEqual("Freemium", result.tier)
        self.assertEqual("xv.t.t+fallback-xv.vpn", result.source)

    def test_no_freemium_fallback_without_vpn(self):
        payload = {"other": json.dumps({"xv.t": {"t": 0}})}
        self.assertIsNone(detect_tier(payload, "missing").tier)

    def test_sdk_tier_names(self):
        for raw, expected in [
            ("TIER_BASIC", "Basic"),
            ("TIER_ADVANCED", "Advanced"),
            ("TIER_PRO", "Pro"),
            ("TIER_FREEMIUM", "Freemium"),
        ]:
            with self.subTest(raw=raw):
                result = detect_tier({"subscription": {"id": "s", "tier": raw}})
                self.assertEqual(expected, result.tier)
                self.assertEqual("subscription.tier", result.source)

    def test_feature_combinations_are_not_used_as_tier_evidence(self):
        result = detect_tier(
            {
                "entitlements": {
                    "xv.vpn": {},
                    "xv.blk.trks": {},
                    "xv.keys": {},
                    "xv.dip": {},
                }
            }
        )
        self.assertIsNone(result.tier)
        self.assertFalse(result.authoritative)

    def test_unknown_integer_is_not_guessed(self):
        result = detect_tier({"xv.t": {"t": 99}})
        self.assertIsNone(result.tier)
        self.assertTrue(result.authoritative)
        self.assertEqual(99, result.raw_value)

    def test_bool_is_not_accepted_as_integer_one(self):
        self.assertIsNone(detect_tier({"xv.t": {"t": True}}).tier)

    def test_decodes_jwt_payload_for_parsing_only(self):
        payload = {"entitlements": {"xv.t": {"t": 2}}}
        encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
        self.assertEqual(payload, decode_jwt_payload(f"a.{encoded}.b"))

    def test_probev2_reports_all_authoritative_tier_fields(self):
        payload = {
            "entitlements": {
                "subscription-123456": json.dumps(
                    {"xv.t": {"t": 2}, "xv.vpn": {"c": 8}, "tier": "TIER_ADVANCED"}
                )
            },
            "exp": 4102444800,
        }
        report = analyze_claims(payload)
        self.assertEqual("Advanced", report["tier_result"]["tier"])
        self.assertEqual([2], report["authoritative_fields"]["xv.t.t_values"])
        self.assertEqual(2, report["entitlement_records"][0]["xv.t.t"])
        self.assertEqual({"t": 2}, report["entitlement_records"][0]["xv.t"])
        self.assertTrue(report["entitlement_records"][0]["tier_fields"])
        self.assertFalse(report["jwt"]["signature_verified"])

    def test_probev2_redacts_credentials_and_identifiers(self):
        value = {
            "access_token": "secret-token",
            "ovpn_password": "secret-password",
            "subscription_id": "subscription-123456",
            "tier": "TIER_PRO",
        }
        safe = redact(value)
        self.assertEqual("<redacted>", safe["access_token"])
        self.assertEqual("<redacted>", safe["ovpn_password"])
        self.assertNotEqual(value["subscription_id"], safe["subscription_id"])
        self.assertEqual("TIER_PRO", safe["tier"])

    def test_probev2_standalone_parser_copy_matches_canonical_source(self):
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(
            (root / "src" / "expressvpn_tier.py").read_bytes(),
            (root / "user_code" / "expressvpn_tier.py").read_bytes(),
        )

    def test_probev2_without_arguments_prompts_like_original_probe(self):
        def encoded(value):
            return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

        token = f"{encoded({'alg': 'none'})}.{encoded({'entitlements': {'xv.t': {'t': 2}}})}.sig"
        srs_body = {"srts": [{"srt": token}]}
        stdout = io.StringIO()
        with (
            mock.patch("builtins.input", return_value="authorized@example.invalid") as email_prompt,
            mock.patch("user_code.probev2.getpass.getpass", return_value="not-a-real-password") as password_prompt,
            mock.patch("user_code.probev2.mobile_login", return_value=("test-token", {})),
            mock.patch(
                "user_code.probev2.fetch_receipts",
                return_value=(srs_body, {"status_code": 200, "ok": True}),
            ),
            contextlib.redirect_stdout(stdout),
        ):
            result = probev2.main([])
        self.assertEqual(0, result)
        email_prompt.assert_called_once_with("Email    : ")
        password_prompt.assert_called_once_with("Password : ")
        self.assertEqual(["Advanced"], json.loads(stdout.getvalue())["summary"]["tiers"])


if __name__ == "__main__":
    unittest.main()
