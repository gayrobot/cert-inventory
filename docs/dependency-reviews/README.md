# Dependency reviews

One file per runtime dependency, written before it is added.

- [cryptography.md](cryptography.md): cryptography, cffi, pycparser. Server
  collector only (P3). The device collector still needs nothing installed.
- [advisories.md](advisories.md): every locked version checked against OSV,
  with the date and the command to repeat it.

Dev tools (ruff, mypy, pytest) are pinned exactly in `pyproject.toml`, resolved
with a release cooldown (`exclude-newer`) and installed wheels-only from the
committed `uv.lock`. They never ship with the tool.
