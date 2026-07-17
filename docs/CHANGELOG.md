# Changelog

## 1.0.0 final — 2026-07-17

- Prepared the free and open-source MIT-licensed v1.0.0 release with GitHub community
  templates, public security reporting, version/link/repository-hygiene checks,
  checksummed release artifacts, and a branded social-preview image.
- Prepared the public GitHub repository with a modern README, publication-safe
  `.gitignore`, CI workflow, contribution guide, security policy, repository metadata,
  and a secret-aware publishing/release guide.
- Finalised the product identity as **TLS Certificate Manager**, a general offline
  private-PKI tool with a specialised RMQTT TLS Pane workflow.
- Added master-password authentication, personal recovery keys, optional five-question
  recovery, authenticated password changes, and an encrypted managed vault.
- Added portable authenticated encrypted `.rtb` backup/restore and confirmed clean-
  installation migration through automated and manual testing.
- Added the application-only Vault Browser with separate **Library…** and
  **External…** selection paths and logical managed-file references.
- Added Root (`pathlen:1`) and Intermediate (`pathlen:0`) CA workflows, Intermediate-
  preferred server/client issuance, hierarchy-aware inspection, and correct chain files.
- Added platform-neutral `tls-server-*` and `tls-client-*` export bundles above the
  specialised RMQTT TLS Pane exporter.
- Added Certificate Library profile download, deletion, inspection, PEM display/copy,
  encrypted inventory, and Overview counts based on Library manifests.
- Added Light/Dark/System themes, responsive split-screen layouts, modern navigation,
  accessible password controls, and an application-window-backed first-run recovery notice.
- Made RSA selectors editable with recommended presets and a validated custom range of
  2048–16384 bits.
- Final verification passed 170 automated tests, release-critical PKI/security tests,
  archive integrity, isolated installation, packaged startup, and uninstallation.

## Documentation clarification

- Clarified that the product is a general offline private-PKI/TLS certificate
  manager with a specialised RMQTT TLS Pane export workflow.
- Added platform categories, certificate-role use cases, a non-RMQTT deployment
  checklist, and explicit third-party compatibility limitations.
- Clarified the scope of Inspector reports so certificate validation is not
  mistaken for automatic target-platform configuration validation.
- Renamed the managed workspace root from `RMQTT-TLS` to `TLS`; existing
  `RMQTT-TLS` workspaces remain supported as migration sources.

## 1.0.0 — 2026-07-13

- Initial offline Ubuntu desktop release.
- Encrypted CA creation/import, server and client certificates, PKCS#12, inspection, validation, secure export, history, settings, tests, and PyInstaller packaging.
- Added the RMQTT TLS Pane readiness/export workflow with listener metadata and schema-v2 manifests.
- Added the Certificate Library and an organised managed workspace (later migrated into the encrypted vault).
- Added live Overview refresh, strict PEM validation, random certificate serials, transactional publication, safe ZIP export, and security regression coverage.
- Fixed a PySide6 background-worker lifetime crash that could close the application immediately after a successful generation or export operation.
- Improved Certificate Inspector with role-specific CA/server/client layouts, concise summaries, unified complete tests, explicit PASS/WARNING/FAIL/NOT RUN results, collapsed redacted OpenSSL details, and separate copy/export action rows.
- Added secure profile-directory loading to Certificate Inspector so recognised CA, server, and client files can be attached automatically without loading passphrases or following symbolic links.
- Updated the user and Inspector testing guides for the current organised workspace, single-test workflow, automatic profile loading, manual-file fallback, report controls, and RMQTT manual export process.
- Initially added policy presets; visible policy selectors were later removed in favour of directly editable commercial defaults.
- Added encrypted Root CA (`pathlen:1`) and Intermediate CA (`pathlen:0`) generation with staged hierarchy validation.
- Added Intermediate-preferred leaf signing, correct trust-bundle/server-fullchain construction, hierarchy-aware manifests, Inspector checks, Library grouping, and RMQTT TLS Pane exports.
- Fixed CA-type switching that previously targeted the import form instead of the creation form.
- Removed duplicate `ca.crt`/`ca.key` aliases from new Root profiles while preserving legacy loading.
- Completed managed/manual parent Root selection, Intermediate failure feedback, canonical manifests, and full Intermediate Inspector validation.
- Expanded the Certificate Library file tree, moved on-demand inspection output below its actions, and added confirmation-protected complete-profile deletion with a destructive toast.
