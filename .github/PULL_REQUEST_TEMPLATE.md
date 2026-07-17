## Summary

Describe the problem and the focused solution.

## Validation

- [ ] `python -m compileall src`
- [ ] `QT_QPA_PLATFORM=offscreen python -m pytest`
- [ ] `python -m ruff check src tests`
- [ ] `python scripts/check_version.py`
- [ ] `python scripts/check_repository_hygiene.py`
- [ ] Relevant documentation and screenshots were updated

## Security and compatibility

- [ ] No private keys, certificates, PKCS#12 files, passphrases, recovery keys, vaults, backups, logs, or personal data are included
- [ ] OpenSSL uses argument arrays, timeouts, redaction, and no `shell=True`
- [ ] Offline operation and existing profile compatibility are preserved
- [ ] User-visible or migration effects are documented

## Screenshots

Include safe screenshots for UI changes, or write “Not applicable”. Screenshots must
contain only fictional data and no sensitive paths or identities.

