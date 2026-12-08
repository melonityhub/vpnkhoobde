import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from final.accchecker import analyze_record, load_bank, load_config, looks_like_credential_line, main


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = load_config(ROOT / "final" / "config.default.json")


class FinalAccountReportTests(unittest.TestCase):
    def test_all_tier_methods_and_precedence_are_separate(self):
        payload = {
            "subscriptions": [{"id": "sub-1", "tier": "TIER_ADVANCED", "plan_type": "Pro"}],
            "entitlements": {
                "sub-1": json.dumps(
                    {
                        "xv.t": {"t": 2},
                        "xv.vpn": {"c": 8},
                        "xv.dip": {},
                    }
                )
            },
            "currentTermEnd": "2099-01-01T00:00:00Z",
            "status": "STATUS_ACTIVE",
        }
        row = analyze_record(payload, "fixture.json", 1, DEFAULT_CONFIG)
        self.assertEqual("Advanced", row["final_plan_type"])
        self.assertEqual("xv.t.t", row["final_plan_source"])
        self.assertEqual("2", row["tier_xv_t_t_raw"])
        self.assertEqual("Advanced", row["tier_xv_t_t_mapped"])
        self.assertEqual("Advanced", row["tier_sdk_mapped"])
        self.assertEqual("Pro", row["tier_explicit_plan_mapped"])
        self.assertEqual("Pro", row["tier_feature_mapped"])
        self.assertFalse(row["tier_conflict"])
        self.assertEqual(8, row["device_count"])
        self.assertGreater(row["days_left"], 0)

    def test_authoritative_tier_disagreement_is_flagged(self):
        payload = {
            "tier": "TIER_PRO",
            "entitlements": {"xv.t": {"t": 2}},
        }
        row = analyze_record(payload, "fixture.json", 1, DEFAULT_CONFIG)
        self.assertEqual("Advanced", row["final_plan_type"])
        self.assertEqual("xv.t.t", row["final_plan_source"])
        self.assertTrue(row["tier_conflict"])
        self.assertIn("disagree", row["final_plan_detail"])

    def test_dynamic_fields_are_added_and_secrets_are_redacted(self):
        payload = {
            "new_api_field": "future-value",
            "access_token": "never-export-this",
            "entitlements": {
                "sub": json.dumps(
                    {"xv.t": {"t": 1}, "nested_password": "never-export-this-either"}
                )
            },
        }
        row = analyze_record(payload, "fixture.json", 1, DEFAULT_CONFIG)
        self.assertEqual("future-value", row["raw.new_api_field"])
        self.assertEqual("<redacted>", row["raw.access_token"])
        self.assertEqual("<redacted>", row["raw.entitlements.sub.nested_password"])

    def test_combo_inputs_are_rejected_without_echoing_credentials(self):
        self.assertTrue(looks_like_credential_line("Email:person@example.invalid"))
        self.assertTrue(looks_like_credential_line("person@example.invalid:not-a-real-password"))
        with tempfile.TemporaryDirectory() as directory:
            bank = Path(directory) / "bank.txt"
            bank.write_text("person@example.invalid:not-a-real-password\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "credential/combo input detected") as context:
                load_bank(bank)
            self.assertNotIn("not-a-real-password", str(context.exception))

    def test_ctrl_c_at_operation_prompt_returns_to_menu(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = dict(DEFAULT_CONFIG)
            config.update({"input_list_dir": "list", "output_dir": "output", "etc_dir": "etc"})
            config_path = root / "config.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            stdout = __import__("io").StringIO()
            with (
                mock.patch("builtins.input", side_effect=["1", KeyboardInterrupt, "4"]),
                mock.patch("sys.stdout", stdout),
            ):
                result = main(["--config", str(config_path)])
            self.assertEqual(0, result)
            self.assertIn("Operation cancelled", stdout.getvalue())

    def test_cli_defaults_to_bank_and_sorts_csv_by_days_left(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "list").mkdir()
            config = dict(DEFAULT_CONFIG)
            config.update(
                {
                    "input_list_dir": "list",
                    "output_dir": "output",
                    "etc_dir": "etc",
                    "default_input_list": "bank.txt",
                    "output_filename_prefix": "test",
                }
            )
            config_path = root / "config.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            later = root / "list" / "later.json"
            sooner = root / "list" / "sooner.json"
            later.write_text(
                json.dumps({"entitlements": {"xv.t": {"t": 3}}, "exp": 4102444800}),
                encoding="utf-8",
            )
            sooner.write_text(
                json.dumps({"entitlements": {"xv.t": {"t": 1}}, "exp": 1893456000}),
                encoding="utf-8",
            )
            (root / "list" / "bank.txt").write_text("later.json\nsooner.json\n", encoding="utf-8")

            with mock.patch("builtins.input", side_effect=["2", "", "4"]) as prompt:
                result = main(["--config", str(config_path)])
            self.assertEqual(0, result)
            self.assertEqual(
                [mock.call("Choice: "), mock.call("Input list [bank.txt]: "), mock.call("Choice: ")],
                prompt.call_args_list,
            )
            csv_path = next((root / "output").glob("test-*.csv"))
            with csv_path.open(encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.reader(handle))
            self.assertEqual("Final plan selected by configured evidence precedence", rows[0][2])
            self.assertEqual("final_plan_type", rows[1][2])
            self.assertEqual("Pro", rows[2][2])
            self.assertEqual("Basic", rows[3][2])
            self.assertTrue((root / "etc").is_dir())


if __name__ == "__main__":
    unittest.main()
