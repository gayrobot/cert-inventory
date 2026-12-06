# cert-inventory: rules for Claude Code sessions

- Tier 0. The tool reads. It never installs, removes or changes a certificate,
  never writes to a keychain, never contacts a host the user didn't name.
- No agent, no model, no API key. Plain code.
- osquery never runs on Skylar's own Mac. Real runs happen on a tart VM; test
  certificates are installed in the VM only. osquery is pinned and
  signature-checked (`pkgutil --check-signature`) before it goes into a VM.
- Certificate fields are untrusted input. Sanitize before printing
  (`cert_inventory/sanitize.py`). Never build a command from them.
- Fail closed: an unrecognised algorithm or parameter is reported as unknown and
  listed for review, never counted as not flagged.
- Standard library first. The only runtime dependency is `cryptography`, for
  the server and files collectors, imported lazily (a test checks the osquery path never
  imports it). Review in `docs/dependency-reviews/`. Certificates are never
  parsed by hand.
- `data/chrome_root_store.json` is made by `scripts/update_root_store.py` from
  one pinned Chromium commit, by hand, never in CI.
- Rules are data in `rules.toml`. Vocabulary in output and rule labels: flag,
  note, unknown, not flagged. Never pass, ok, safe, compliant, vulnerable,
  broken (a test checks).
- No outbound network in tests (`tests/conftest.py` refuses non-loopback).
  No secrets anywhere; gitleaks runs in pre-commit and CI.
- Every change goes through a PR. Never push to main. Skylar reviews and merges.
- Check before pushing: `uv run --locked scripts/check.py`.
