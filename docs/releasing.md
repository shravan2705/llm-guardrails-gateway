# Releasing

Publishing a GitHub release builds the package, tests it and uploads it to PyPI. No password or token is stored:
PyPI trusts the `publish.yml` workflow in this repository
([Trusted Publishing](https://docs.pypi.org/trusted-publishers/)).

1. Change `__version__` in `guardrails_gateway/__init__.py` and merge it to `main`.
2. On GitHub, create a release with the tag `v` + that version, for example `v0.1.0`.
3. Watch the **publish** workflow under Actions. The new version is then on PyPI.

The workflow stops before uploading if the tag and version differ, a test fails, or the README can't be shown on PyPI.
A version number can be used only once, even if the release is deleted.
