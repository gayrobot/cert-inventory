# Known-advisory check of the lock file

A record of each time every version pinned in `uv.lock` was checked against a
public advisory database. Re-run before a release and after any lock change.

## 2026-12-06, lock at `abde9d5`

- **Source:** OSV (`https://api.osv.dev/v1/querybatch`), ecosystem PyPI. Only
  package names and versions were sent.
- **How:** the 15 registry packages in `uv.lock`, read with `tomllib`, one
  query each for the exact locked version.
- **Result:** no advisories for any of them.

| Package | Version | Used for |
|---|---|---|
| cryptography | 50.0.2 | runtime: files and server collectors |
| cffi | 2.1.1 | runtime, via cryptography |
| pycparser | 3.12 | runtime, via cffi |
| ruff | 0.17.6 | dev |
| mypy | 2.4.1 | dev |
| mypy-extensions | 1.2.0 | dev |
| librt | 0.17.0 | dev, via mypy |
| ast-serialize | 0.13.1 | dev, via mypy |
| pathspec | 1.1.1 | dev, via mypy |
| typing-extensions | 4.16.0 | dev, via mypy |
| pytest | 9.2.0 | dev |
| pluggy | 1.7.0 | dev, via pytest |
| iniconfig | 2.3.1 | dev, via pytest |
| packaging | 26.3 | dev, via pytest |
| pygments | 2.21.0 | dev, via pytest |

"No advisories" means none were published for these versions on that date,
not that the packages have no flaws. The osquery path imports none of them.

To repeat it (sends package names and versions to osv.dev):

```bash
python3 -I -c 'import tomllib, json; l = tomllib.load(open("uv.lock", "rb")); print(json.dumps({"queries": [{"package": {"ecosystem": "PyPI", "name": p["name"]}, "version": p["version"]} for p in l["package"] if p.get("source", {}).get("registry")]}))' | curl -sS -X POST https://api.osv.dev/v1/querybatch -H 'Content-Type: application/json' --data-binary @-
```

A result of only empty objects (`{"results":[{},{},...]}`) means no advisories.
