# Dependency reviews

One file per runtime dependency, written before it is added. Through P2 there
are none: osquery parses the certificates and `tomllib` reads the rules.

Dev tools (ruff, mypy, pytest) are pinned exactly in `pyproject.toml`, resolved
with a release cooldown (`exclude-newer`) and installed wheels-only from the
committed `uv.lock`. They never ship with the tool.
