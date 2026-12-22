# Sample CBOMs from real repositories

CycloneDX 1.6 CBOMs written by `quantumsafe-scan` 0.4.9 (from PyPI) scanning
four public repositories on 2026-12-22, with:

```bash
quantumsafe scan --repo https://github.com/<owner>/<repo> --no-sync --output <repo>.cbom.json
```

All four validate against the official CycloneDX 1.6 JSON schema in strict mode
(`cyclonedx-python-lib`'s `JsonStrictValidator`).

| File | Repository @ commit | What it shows |
|---|---|---|
| `python-jose.cbom.json` | [mpdavis/python-jose](https://github.com/mpdavis/python-jose) @ `018b310ddb8b` | Small: 7 algorithms, 4 libraries (one pinned in `requirements-dev.txt`), 4 `provides` links |
| `paramiko.cbom.json` | [paramiko/paramiko](https://github.com/paramiko/paramiko) @ `e93073265bd7` | Medium: 10 algorithms, from RSA and ECDSA to 3DES and MD5, 2 libraries |
| `bitcoinjs-lib.cbom.json` | [bitcoinjs/bitcoinjs-lib](https://github.com/bitcoinjs/bitcoinjs-lib) @ `213563ff6b6e` | npm: versions from `package-lock.json` (`tiny-secp256k1@2.2.3`), secp256k1 wallet keys |
| `poetry.cbom.json` | [python-poetry/poetry](https://github.com/python-poetry/poetry) @ `2ff8206a5117` | Transitive: `cryptography@50.0.2` only in `poetry.lock`, with `quantumsafe:scope` = `transitive` |

How the files are shaped:

- Each algorithm is a `cryptographic-asset` component (`assetType: algorithm`,
  `primitive`, `nistQuantumSecurityLevel`), with every file and line in
  `evidence.occurrences`.
- Each crypto library is a `library` component with a purl, linked to the
  algorithms it provides through `dependencies[].provides`.
- `bom-ref` values are short (`crypto-0`, `lib-0`), and QuantumSafe's own data
  is in namespaced `properties` (`quantumsafe:risk`, `quantumsafe:scope`).
- Algorithm assets only: no certificates, protocols or OIDs.

Locations are relative to each repository's root. The findings describe those
repositories at the commits above, not their current state.
