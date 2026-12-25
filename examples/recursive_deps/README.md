# Recursive dependencies example

Two small projects whose packages depend on other packages, which depend on others.
Use them to try `noor deps-graph`.

| Folder | What it shows |
| --- | --- |
| `npm/` | `express`, `lodash` and `axios`: 3 direct packages, 30 more behind them, 5 levels deep. `ms` appears in two versions (2.0.0 under `debug`, 2.1.3 elsewhere), and many packages are needed by several others. |
| `python/` | `httpx` with a shared diamond (`anyio` and `httpcore` both need `idna` and `sniffio`) three levels deep. |

```bash
noor deps-graph examples/recursive_deps/npm/package.json --open            # offline: structure only
noor deps-graph examples/recursive_deps/npm/package.json --network --open  # also looks up known security problems
noor deps-graph examples/recursive_deps/python/pyproject.toml --network --open
```

`npm-map.html` and `python-map.html` are ready-made results (open them in a browser; the
**Download SBOM** button saves the CycloneDX file). `npm-sbom.cdx.json` is the same SBOM as
`noor sbom examples/recursive_deps/npm/package.json --network` produces.
They also show the decisions (what to do first, by whom, how soon). They were generated with `--network` on 2026-12-23: the old package versions were chosen on
purpose because they have published security advisories, so the map shows risk colours.
Advisory databases change, so a fresh run can show different findings.

The chain of dependencies comes from the lockfile next to each manifest. These lockfiles are
simplified for illustration (no integrity hashes), so they are not meant for `npm install` or
`uv sync`.
