import copy
import json
import unittest

from tasveergate import audit, main

GOOD = json.load(open("examples/good-manifest.json", encoding="utf-8"))
RISKY = json.load(open("examples/risky-manifest.json", encoding="utf-8"))


def codes(findings):
    return {f["code"] for f in findings}


class TasveerGateTests(unittest.TestCase):
    def test_good_manifest_is_clean(self):
        self.assertEqual(audit(GOOD), [])

    def test_risky_manifest_flags_receipt_gaps(self):
        found = codes(audit(RISKY))
        for code in ("no-approval", "no-credits-file", "missing-hash",
                     "missing-provider", "terms-not-acknowledged",
                     "duplicate-path", "bad-hash", "bad-frames",
                     "secret-looking-string"):
            self.assertIn(code, found)

    def test_duplicate_hash_flagged(self):
        manifest = copy.deepcopy(GOOD)
        manifest["assets"][1]["sha256"] = manifest["assets"][0]["sha256"]
        self.assertIn("duplicate-hash", codes(audit(manifest)))

    def test_empty_manifest_flagged(self):
        self.assertIn("no-assets", codes(audit({})))

    def test_roman_urdu_prompt_language_accepted(self):
        self.assertNotIn("unknown-prompt-language", codes(audit(GOOD)))

    def test_unknown_prompt_language_flagged(self):
        manifest = copy.deepcopy(GOOD)
        manifest["assets"][0]["prompt_language"] = "xx"
        self.assertIn("unknown-prompt-language", codes(audit(manifest)))

    def test_missing_alt_text_is_medium(self):
        manifest = copy.deepcopy(GOOD)
        del manifest["assets"][0]["alt_text"]
        found = [f for f in audit(manifest) if f["code"] == "missing-alt-text"]
        self.assertEqual(found[0]["severity"], "medium")

    def test_decorative_asset_needs_no_alt_text(self):
        manifest = copy.deepcopy(GOOD)
        del manifest["assets"][0]["alt_text"]
        manifest["assets"][0]["decorative"] = True
        self.assertNotIn("missing-alt-text", codes(audit(manifest)))

    def test_filename_alt_text_flagged(self):
        manifest = copy.deepcopy(GOOD)
        manifest["assets"][0]["alt_text"] = "hero-idle.png"
        self.assertIn("filename-alt-text", codes(audit(manifest)))

    def test_cli_good_example_passes_gate(self):
        self.assertEqual(main(["examples/good-manifest.json", "--fail-on", "high"]), 0)

    def test_cli_risky_example_fails_gate(self):
        self.assertEqual(main(["examples/risky-manifest.json", "--fail-on", "high"]), 1)

    def test_cli_json_output(self):
        self.assertEqual(main(["examples/good-manifest.json", "--json"]), 0)


if __name__ == "__main__":
    unittest.main()
