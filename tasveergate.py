#!/usr/bin/env python3
"""TasveerGate: audit an AI sprite asset manifest before it ships.

Read-only, stdlib only, no network. AI sprite tools are good at turning a
prompt into characters, moves and maps. The weak point is the receipt: months
later nobody can say which provider and model made an asset, under what terms,
who approved it, whether the credits file travelled with it, or whether the
file on disk is still the file that was approved. TasveerGate checks that
manifest and gives a plain receipt, with a Roman Urdu summary.
"""
import argparse
import json
import re
import sys

SEVERITY = {"low": 1, "medium": 2, "high": 3}
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9]{16,}|api[_-]?key\s*[:=]|bearer\s+[A-Za-z0-9._-]{16,}|"
    r"password\s*[:=]|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)
KNOWN_LANGS = {"en", "ur", "hi", "ur-latn", "hi-latn", "roman-urdu", "roman-hindi"}


def finding(severity, code, asset, message):
    return {"severity": severity, "code": code, "asset": asset, "message": message}


def audit(manifest):
    findings = []
    assets = manifest.get("assets")
    if not isinstance(assets, list) or not assets:
        return [finding("high", "no-assets", "-", "manifest has no assets list")]

    if not manifest.get("approved_by"):
        findings.append(finding("high", "no-approval", "-",
                                "no approved_by receipt for the whole pack"))
    if not manifest.get("credits_file"):
        findings.append(finding("medium", "no-credits-file", "-",
                                "no credits_file named for the pack"))

    seen_hashes = {}
    seen_paths = {}
    for i, asset in enumerate(assets):
        name = asset.get("path") or f"asset[{i}]"
        if not asset.get("path"):
            findings.append(finding("high", "missing-path", name, "asset has no path"))
        elif name in seen_paths:
            findings.append(finding("medium", "duplicate-path", name,
                                    "same path listed twice"))
        seen_paths[name] = i

        digest = str(asset.get("sha256") or "")
        if not digest:
            findings.append(finding("high", "missing-hash", name,
                                    "no sha256, cannot prove the shipped file is the approved file"))
        elif not SHA256_RE.match(digest):
            findings.append(finding("high", "bad-hash", name,
                                    "sha256 is not 64 hex characters"))
        elif digest.lower() in seen_hashes:
            findings.append(finding("medium", "duplicate-hash", name,
                                    f"same sha256 as {seen_hashes[digest.lower()]}"))
        else:
            seen_hashes[digest.lower()] = name

        if not asset.get("provider"):
            findings.append(finding("high", "missing-provider", name,
                                    "no provider recorded"))
        if not asset.get("model"):
            findings.append(finding("medium", "missing-model", name,
                                    "no model recorded"))
        if asset.get("terms_acknowledged") is not True:
            findings.append(finding("high", "terms-not-acknowledged", name,
                                    "provider terms not acknowledged; generated art follows provider terms, not the tool licence"))
        if not asset.get("licence_basis"):
            findings.append(finding("medium", "missing-licence-basis", name,
                                    "no licence_basis (for example original character, own photo, licensed reference)"))
        if not asset.get("prompt"):
            findings.append(finding("medium", "missing-prompt", name,
                                    "no prompt recorded, asset cannot be reproduced or reviewed"))
        lang = str(asset.get("prompt_language") or "").lower()
        if not lang:
            findings.append(finding("low", "missing-prompt-language", name,
                                    "prompt_language not recorded"))
        elif lang not in KNOWN_LANGS:
            findings.append(finding("low", "unknown-prompt-language", name,
                                    f"prompt_language '{lang}' is not a known tag"))
        alt = str(asset.get("alt_text") or "").strip()
        decorative = asset.get("decorative") is True
        if decorative and alt:
            findings.append(finding("low", "decorative-with-alt-text", name,
                                    "marked decorative but carries alt_text; pick one"))
        elif not decorative and not alt:
            findings.append(finding("medium", "missing-alt-text", name,
                                    "no alt_text and not marked decorative; screen reader users get nothing"))
        elif alt and (alt.lower() in name.lower() or alt.lower().endswith(
                (".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg"))):
            findings.append(finding("low", "filename-alt-text", name,
                                    "alt_text looks like a filename, not a description"))
        frames = asset.get("frames")
        if frames is not None and (not isinstance(frames, int) or frames < 1):
            findings.append(finding("medium", "bad-frames", name,
                                    "frames must be a positive integer"))
        for field in ("prompt", "alt_text", "licence_basis", "notes"):
            value = asset.get(field)
            if isinstance(value, str) and SECRET_RE.search(value):
                findings.append(finding("high", "secret-looking-string", name,
                                        f"secret-looking string in {field}"))
    return findings


def roman_urdu_summary(findings, total):
    high = sum(1 for f in findings if f["severity"] == "high")
    if not findings:
        return (f"Roman Urdu summary: {total} assets check ho gaye, koi masla nahi mila. "
                "Har asset ka hash, provider, terms aur approval receipt mojood hai.")
    return (f"Roman Urdu summary: {total} assets check ho gaye, {len(findings)} maslay milay, "
            f"jin mein {high} high severity hain. Ship karne se pehle high walay theek karein.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Audit an AI sprite asset manifest.")
    parser.add_argument("manifest", help="path to manifest JSON")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--fail-on", choices=["low", "medium", "high"], default=None,
                        help="exit 1 when a finding meets this severity")
    args = parser.parse_args(argv)

    with open(args.manifest, encoding="utf-8") as fh:
        manifest = json.load(fh)
    findings = audit(manifest)
    total = len(manifest.get("assets") or [])
    summary = roman_urdu_summary(findings, total)

    if args.json:
        print(json.dumps({"assets": total, "findings": findings,
                          "summary": summary}, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity']}] {f['code']} {f['asset']}: {f['message']}")
        print(f"{total} assets, {len(findings)} findings")
        print(summary)

    if args.fail_on and any(SEVERITY[f["severity"]] >= SEVERITY[args.fail_on]
                            for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
