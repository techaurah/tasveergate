# TasveerGate

Audit an AI sprite asset manifest before it ships. Read-only, stdlib Python, no network.

AI sprite tools are good at turning one prompt into characters, moves, maps and whole browser games. The weak point is the receipt. Months later nobody can say which provider and model made an asset, under what terms, who approved it, whether the credits file travelled with the frames, or whether the file on disk is still the file that was approved. TasveerGate checks that manifest before a pack ships and gives a plain receipt.

## What it checks

- Every asset has a path, a valid sha256, a named provider and model
- Provider terms acknowledged per asset, because generated art follows the provider terms, not the tool licence
- A licence basis per asset, for example original character, own photo, or licensed reference
- The prompt is recorded, with its language tag, including Urdu, Hindi, Roman Urdu and Roman Hindi prompts
- An approval receipt (approved_by) and a credits file for the whole pack
- Accessibility: every asset carries alt_text or an explicit decorative flag, and alt text is a real description, not a filename
- Duplicate paths and duplicate hashes, bad frame counts
- Secret-looking strings hiding in prompts or notes

## Usage

    python tasveergate.py examples/good-manifest.json --fail-on high
    python tasveergate.py examples/risky-manifest.json --json

Exit code is 1 when a finding meets the --fail-on severity, so it works as a CI gate before a sprite pack is published or handed to a client. Output ends with a Roman Urdu summary for small teams.

## Input format

A JSON file with a pack object (pack, approved_by, credits_file) and an assets list (path, sha256, provider, model, terms_acknowledged, licence_basis, prompt, prompt_language, alt_text, decorative, frames). See examples/.

## Why

Built by TechAura after studying trending AI sprite and game art projects. The gap we kept seeing: strong generation and provenance, but no per-asset accessibility metadata, no licence basis field, and Urdu and Hindi prompt workflows treated as an afterthought. Browser games built from these sprites need alt text or a decorative flag for screen reader users. TasveerGate is original code, MIT licensed.

## Tests

    python -m unittest -v

Built by [TechAura](https://techaurah.com), AI and Software Engineering.
