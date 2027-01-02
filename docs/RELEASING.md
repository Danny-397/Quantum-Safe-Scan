# Releasing QuantumSafe

**Pushing a `v*` tag publishes to PyPI straight away.** Creating a GitHub release
creates the tag, so it does the same. There is no approval step, and PyPI never
accepts the same version twice.

## 1. Version-bump pull request

Change the version in every place that names it:

| File | What to change |
| --- | --- |
| `pyproject.toml` | `version` |
| `cli/__init__.py` | `__version__` |
| `CITATION.cff` | `version` and `date-released` |
| `action.yml` | the example in the `version` input's description |
| `README.md` | the same example in the Action table, and the tag in the `uses:` line above it |
| `CHANGELOG.md` | move the `[Unreleased]` entries under `[X.Y.Z] — date`, and update the compare links at the bottom |

If the release adds tests, `python tools/check_test_count.py --fix` updates the
counts in `README.md` and `docs/TECHNICAL_REPORT.md`; CI fails when they are wrong.

`README.md` is also the PyPI page, where relative paths do not work. Use full
URLs in it: `raw.githubusercontent.com/.../main/...` for images and
`github.com/.../blob/main/...` for files.

Check the build, then merge once CI is green:

```bash
rm -rf dist build *.egg-info
python -m build
python -m twine check dist/*
```

## 2. Publish

If the merge and the release fall on different days, correct the date in
`CHANGELOG.md` and `CITATION.cff` first. Then, with that version's changelog
section saved as `notes.md`:

```bash
gh release create vX.Y.Z --target main --title "vX.Y.Z" --notes-file notes.md
```

The tag starts [`publish.yml`](../.github/workflows/publish.yml), which builds the
package and uploads it with PyPI trusted publishing, so no token is needed.

## 3. Check the install

Once the "Publish to PyPI" run is green, in a fresh virtual environment:

```bash
pip install --no-cache-dir quantumsafe-scan==X.Y.Z
quantumsafe version
```

## 4. Update the DOI

Zenodo archives each GitHub release and gives it its own DOI, sometimes after a
delay. <https://zenodo.org/api/records/23843488> leads to the newest version; when it
shows the new one, put that DOI in the README's "Citing" section with a small
pull request. The all-versions DOI in the badge and `CITATION.cff` stays the same.
