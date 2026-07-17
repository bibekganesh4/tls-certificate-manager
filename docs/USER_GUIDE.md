# TLS Certificate Manager — User Guide

TLS Certificate Manager is free and open-source MIT-licensed software. It runs
offline through the local OpenSSL executable, contains no telemetry or analytics,
requires no account or subscription, and does not upload certificate or key material.

## 1. Application overview

TLS Certificate Manager is an offline desktop utility for creating and
reviewing private PKI material. Its standard X.509/PEM Root CA, Intermediate CA,
server, and client certificates can support RMQTT and other manually configured
TLS platforms. It uses the locally installed OpenSSL executable and adds a
specialised readiness/export workflow for the RMQTT Admin Dashboard TLS Pane.
It does not use cloud services, upload certificates, modify target services, or
restart services.

The application supports three principal certificate roles:

- **Certificate Authority (CA):** signs server and client certificates.
- **Server certificate:** identifies a server and contains DNS or IP Subject Alternative Names (SANs).
- **Client certificate:** identifies a client for mutual TLS or certificate-based authentication.

### Validated certificate hierarchy

The recommended and validated production hierarchy is:

```text
Root Certificate Authority
└── Intermediate Issuing Certificate Authority
    ├── RMQTT Server Certificate
    └── MQTT Client Certificate
```

The Root Certificate Authority is the trust anchor and should be kept offline or
on a tightly controlled system. The Intermediate Issuing Certificate Authority
performs routine server and client certificate issuance. The RMQTT server and
MQTT client certificates are leaf certificates and must not be used to sign
other certificates.

All deployment is manual. Review generated files and copy only the required public certificates and leaf private key to the target platform. Never deploy or disclose `ca.key`.

### Supported use cases

- MQTTS, MQTT over WSS, and MQTT mutual TLS on compatible brokers.
- HTTPS/WSS endpoints on manually configured servers and reverse proxies.
- Internal REST, gRPC, TCP, WebSocket, and service-to-service TLS.
- IoT device, gateway, application, user, and workload identities.
- Private development, testing, staging, lab, and controlled production PKI.

Common compatible targets include RMQTT, Mosquitto, EMQX, VerneMQ, NanoMQ,
Nginx, Apache HTTP Server, HAProxy, and applications accepting standard PEM
certificates. Compatibility is conditional: consult the target documentation
for formats, chain order, key encryption, ownership, and service activation.

Only **RMQTT TLS Pane Export** is an RMQTT-specific deployment assistant.
Other targets should use the general generation, Inspector, Library, and Export
Bundles workflows, followed by their own documented manual configuration.

## 2. Safety and data handling

- OpenSSL runs locally with argument arrays; no shell command interpolation is used.
- Passwords and passphrases are not saved in settings, history, manifests, reports, or logs.
- CA keys are encrypted. Server keys are unencrypted for unattended service startup and receive owner-only `0600` permissions.
- Client keys may be encrypted. Private keys and PKCS#12 files receive `0600` permissions.
- Generation uses a mode-`0700` temporary staging directory. Files are validated before publication.
- Output traversal and unsafe symbolic-link targets are rejected.
- Application data is stored under `~/.local/share/rmqtt-tls-manager/`.
- Configuration is stored under `~/.config/rmqtt-tls-manager/`.

Back up CA files securely. Losing `ca.key` prevents issuance of additional certificates from that CA. Disclosure of `ca.key` compromises every certificate signed by it.

## 3. Interface controls

- Use the left navigation bar to open a pane.
- The current pane name appears in the top bar.
- Use the sun/moon button in the top-right corner to switch between Dark and Light themes.
- A progress bar appears while an OpenSSL operation runs. Certificate operations run in a background worker and do not block the interface.
- Required fields are marked with `*`. A generation button remains disabled until its required inputs pass basic validation.
- Use **Browse** to avoid typing file paths manually.
- Certificate/profile inputs that can use managed material provide **Library…** and
  **External…** actions. **Library…** opens the application-only Vault Browser and
  shows logical Certificate Library names without exposing the temporary decrypted
  workspace path. **External…** opens the operating-system file chooser for material
  stored outside the encrypted vault.
- The application version appears in the bottom-right corner.
- Input sections have a compact reset icon in the top-right corner. It restores only
  that section's defaults, clears its sensitive fields and results, and does not display
  a reset message. Resetting one CA section does not alter the other CA workflow.

## 4. Pane reference

The navigation is organised by workflow: **Dashboard** for status,
**Certificates** for CA/server/client issuance, **Inspect & Manage** for analysis and the
local library, **Deployment** for general exports followed by specialised RMQTT exports, and **Application** for history,
preferences, and product information. Group labels are informational and are skipped
during keyboard pane navigation.

### Overview

Purpose: shows the state of the local certificate workspace.

- **OpenSSL:** reports whether the backend is ready. Certificate generation requires OpenSSL.
- **Certificate Authorities:** number of CA profiles currently present in Certificate Library.
- **Server Certificates:** number of server profiles currently present in Certificate Library.
- **Client Certificates:** number of client profiles currently present in Certificate Library.
- **Certificate health:** scans library manifests for certificates expiring within 7, 30, and 90 days.
- **Technical summary:** shows the OpenSSL version, library location, managed-profile count, application-data directory, and operation-history count.

Certificate inventory and operation history are independent. Clearing History does not change the Overview certificate counts. Counts change only when profiles are added to or removed from the selected managed Certificate Library.

### Certificate Authority

Purpose: creates a new private CA or validates and imports an existing CA.

Choose the CA type first. There is no Certificate Policy Preset selector in this pane. **Root Certificate Authority** starts at RSA-4096/3650 days and creates critical `CA:TRUE, pathlen:1`. Keep its encrypted key offline or tightly controlled. **Intermediate Certificate Authority** starts at RSA-3072/1825 days, creates critical `CA:TRUE, pathlen:0`, and requires the signing Root certificate, key, and passphrase plus a separate Intermediate-key passphrase. Validity and RSA size remain directly editable.

Root mode displays only Root details and uses **Create Root Certificate Authority**. It creates `root-ca.crt`, `root-ca.key`, and `manifest.json` without generic duplicates. Intermediate mode displays **Parent Root Certificate Authority**, where **Managed Root CA Profile — recommended** lists only Root manifests and **Manual Root CA Files** accepts explicit files. Managed resolution prefers canonical Root filenames and supports legacy `ca.crt`/`ca.key`. The action changes to **Generate Intermediate Certificate Authority**.

An Intermediate profile publishes `intermediate-ca.crt`, `intermediate-ca.key`, `intermediate-ca.csr`, `root-ca.crt`, `ca-chain.crt`, and `manifest.json`. Before publication the app verifies signature trust, certificate/key and CSR/key relationships, issuer continuity, purpose, path length, and chain order.

The pane contains two separate cards. Use **Create a new Certificate Authority** when
starting a new PKI. Use **Validate and Add Existing CA to Library** only when you
already possess a CA certificate and its matching private key. Fields in one card are
not required by the other workflow.

#### New authority fields

- **Common Name:** required CA identity, for example `Internal Services Root CA`. Enter it once: it is also the new profile name used by the Certificate Library, History, manifest, and success result.
- **Organisation / Organisational Unit:** optional subject ownership fields.
- **Country:** optional two-letter country code, for example `NP`, `US`, or `GB`.
- **State or Province / Locality:** optional subject location fields.
- **Email:** optional administrative contact.
- **Validity:** CA lifetime in days; default `3650`.
- **RSA key size:** choose `2048`, `3072`, or `4096` from the dropdown, or type a custom whole-number size from `2048` to `16384` bits. Root defaults to `4096` and Intermediate defaults to `3072`.
- **Private-key passphrase / confirmation:** required, matching, minimum eight characters.
- **Live confirmation:** the confirmation border is red while a typed value differs and green when it exactly matches a valid passphrase.
- **Eye controls:** show or hide each CA passphrase locally; fields are masked by default and values are never stored.
- **Managed profile directory:** read-only preview derived from the Common Name. It follows `<managed workspace>/certificate-authorities/<safe-common-name>`. For example, `RMQTT Commercial Root CA 2026` becomes `rmqtt-commercial-root-ca-2026`.

**Create Root Certificate Authority** generates:

- `root-ca.crt` — public Root CA certificate.
- `root-ca.key` — encrypted Root CA private key; keep offline or tightly controlled.
- `manifest.json` — non-sensitive certificate metadata.

After successful generation, a green confirmation panel appears inside the Create card.
It shows the Common Name-derived profile name, output directory, and generated filenames.

The safe directory slug trims whitespace, lowercases letters, converts separators and unsafe punctuation to hyphens, collapses repeated hyphens, preserves safe Unicode letters, and blocks traversal or absolute-path injection. It never alters the Common Name stored in the certificate. If the derived non-empty directory already exists, initial generation is disabled and the pane displays its exact path. Change the Common Name for a separate CA; renewal requires a future explicit workflow.

The CA certificate is created with critical `CA:TRUE`, certificate-signing and CRL-signing usage, and key identifiers.

#### Validate and add an existing authority

- **Library profile name:** local organisational name used to derive the managed folder.
- **Existing CA certificate:** existing public CA certificate, normally `ca.crt`.
- **Matching CA private key:** corresponding encrypted private key, normally `ca.key`.
- **Optional intermediate chain:** chain used for structural verification when applicable.
- **Private-key passphrase:** passphrase required to open the selected key.
- **Managed library destination:** automatically derived destination for validated copies.

**Validate and Add CA to Library** confirms that the certificate is a CA, is not expired,
can be opened, and matches the selected private key. It then places protected copies and
a non-sensitive `manifest.json` in the managed library. It does not generate a new
certificate or private key, and the original source files remain unchanged. A green
success panel identifies the managed copy and all managed filenames.

### Server Certificate

Purpose: creates a `serverAuth` certificate for an RMQTT listener or another
compatible TLS server, broker, API, gateway, reverse proxy, or network service.

Select **Intermediate CA Profile — recommended**, **Root CA Profile — allowed with warning**, or **External CA files**. Selecting a managed Intermediate folder automatically attaches its issuing certificate/key, Root certificate, and trust chain. Intermediate output adds `root-ca.crt`, `ca-chain.crt`, and `server-fullchain.crt`; the trust bundle is Intermediate then Root, while the server full chain is server then Intermediate and excludes Root.

- **Signing CA certificate / private key:** the selected issuing CA files; new Root profiles use `root-ca.crt`/`root-ca.key`, while legacy `ca.crt`/`ca.key` profiles remain supported.
- **CA passphrase:** unlocks the signing key for this operation only.
- **CA passphrase visibility:** the eye control temporarily shows or remasks the value; it remains masked by default and is never stored.
- **Common Name:** primary subject name and the new profile name used by the Library, History, manifest, success result, and managed-directory slug.
- **DNS SANs:** one DNS name per line, such as `api.example.com` or `localhost`.
- **IP SANs:** one IPv4 or IPv6 address per line, such as `192.168.1.20` or `127.0.0.1`.
- **Organisation, Organisational Unit, Country, State, Locality:** optional subject fields.
- **Validity:** certificate lifetime in days; default `180`.
- **RSA key size:** default `3072`. The recommended dropdown values are `2048`, `3072`, and `4096`; a custom whole-number size from `2048` to `16384` bits may also be typed directly.
- **Managed profile directory:** read-only path derived safely from Common Name. Existing non-empty profiles are never overwritten or automatically renamed.

There is no policy or SAN preset selector. DNS and IP fields start empty and the app never inserts `localhost`, `127.0.0.1`, a hostname, or an IP. At least one valid DNS or IP SAN is mandatory. Values are trimmed and duplicates removed. Add every hostname or address clients will actually use. Modern clients validate SANs rather than relying on the Common Name.

**Generate Server Certificate** creates:

- `server.key` — unencrypted private key with `0600` permissions.
- `server.csr` — certificate signing request.
- `server.crt` — CA-signed server certificate.
- `ca.crt` — public issuer copy.
- `manifest.json` — non-sensitive metadata.

Successful generation displays a green result panel directly below the action button.
It identifies the output directory, generated files, completed validation checks, and
the `0600` server-key protection. Generation failures use a concise red corrective
message without exposing lengthy OpenSSL diagnostics.

The single-root workflow does not generate a full chain by default. A normal server chain contains the leaf followed by nearest-to-farthest intermediate CAs; the root remains separate as `ca.crt`. An optional leaf-first `server-fullchain.crt` is exported only when explicitly selected and validated.

The certificate includes `CA:FALSE`, `serverAuth`, digital-signature/key-encipherment usage, SANs, and key identifiers. The app validates its chain, purpose, SAN presence, and key match before publishing it. Typical uses include MQTTS, WSS, HTTPS, reverse proxies, APIs, gRPC, and private TCP/TLS services.

### Client Certificate

Purpose: creates a `clientAuth` identity for mutual TLS, MQTT authentication,
application clients, users, services, gateways, or devices.

Issuing CA selection matches the Server pane and prefers an Intermediate CA Profile. Intermediate-signed output includes the issuing `ca.crt`, separate `root-ca.crt`, ordered `ca-chain.crt`, client certificate/key/CSR, manifest, and optional `client.p12` with the available CA chain.

- **MQTT client identifier:** required client identity metadata; it can also represent a general client/device identifier.
- **Signing CA certificate / private key / passphrase:** issuing authority credentials.
- **Common Name:** certificate subject identity and the new profile name used by the Library, History, manifest, success result, and managed-directory slug.
- **Organisation / Organisational Unit:** optional subject fields.
- **Validity:** default `180` days.
- **RSA key size:** default `3072`. The recommended dropdown values are `2048`, `3072`, and `4096`; a custom whole-number size from `2048` to `16384` bits may also be typed directly.
- **Encrypt client private key:** optional and off by default. Selecting it enables the private-key passphrase field and encrypts `client.key`; clearing it disables and clears that field.
- **Private-key passphrase:** enabled only when key encryption is selected; minimum eight characters.
- **Generate PKCS#12 bundle:** optional and off by default. Selecting it enables the export-passphrase field and adds `client.p12`; clearing it disables and clears that field.
- **PKCS#12 export passphrase:** enabled and required only when PKCS#12 generation is selected.
- **Files to generate:** previews the exact requested output and states whether `client.key` is encrypted and whether `client.p12` will be included.
- **Managed profile directory:** read-only path derived safely from Common Name. Existing non-empty profiles are never overwritten or automatically renamed.

Generated files are `client.key`, `client.csr`, `client.crt`, `ca.crt`, `manifest.json`, and optional `client.p12`. All three passphrase fields have local show/hide controls and remain masked by default. After generation, the result panel lists the files actually published. When PKCS#12 is requested, generation succeeds only after `client.p12` exists, is non-empty, and parses with the supplied export passphrase. Its filename is recorded in the non-sensitive manifest and History metadata and is discoverable in Certificate Library. The certificate includes `CA:FALSE`, `clientAuth`, digital-signature/key-encipherment usage, and key identifiers.

### Certificate Inspector

Purpose: provides role-aware, summary-first inspection without displaying private material.

First select **Root Certificate Authority Files**, **Intermediate Certificate Authority Files**, **Server Certificate Files**, or **Client Certificate Files**. The pane immediately shows only the relevant certificate, key, CSR, issuing/root CA, chain, full-chain, and PKCS#12 selectors. Changing file type clears incompatible selections, summaries, results, and every entered passphrase.

The profile-directory selector remains optional. Selecting a managed profile automatically attaches recognised canonical files and legacy Root CA files (`ca.crt`/`ca.key`). You may instead select every file manually. Key passphrase fields appear only after a private key is selected; the PKCS#12 passphrase appears only after a PKCS#12 bundle is selected.

Use the optional **Profile directory** selector to load a generated profile folder. The Inspector safely maps recognized direct files into their corresponding fields:

- Root CA: `root-ca.crt`, `root-ca.key` (or legacy `ca.crt`, `ca.key`).
- Intermediate CA: `intermediate-ca.crt`, `intermediate-ca.key`, `intermediate-ca.csr`, `root-ca.crt`, and `ca-chain.crt`.
- Server: `server.crt`, `ca.crt`, `server.key`, `server.csr`, and optional `server-fullchain.crt`.
- Client: `client.crt`, `ca.crt`, `client.key`, `client.csr`, and optional `client.p12`.

The selected folder must match the chosen file type. Symlinked profile folders/files are refused. Passphrases are never loaded and must be entered manually when required. Leave Profile directory empty to browse and attach every file individually.

Choose the file type before choosing the profile directory. Changing the file type clears the previous role's file selections and secret fields, preventing files from different profiles from being mixed. Profile loading checks only recognised files directly inside the selected folder; it does not recursively search unrelated subdirectories.

Every workflow presents one primary action: **Run Complete Test**. It parses the certificate, fills the concise summary, enforces the selected Root/Intermediate/Server/Client role from certificate extensions, performs mandatory purpose and validity checks, and runs each applicable companion-file check. Missing optional files appear as **NOT RUN**, not failures. Intermediate chains must be Intermediate then Root; server full chains must be leaf first and omit the Root. Server certificates require a SAN; client certificates do not.

For Server and Client files, leave **Issuing CA hierarchy** on **Auto-detect — default and recommended**. The Inspector combines non-sensitive manifest metadata with X.509 issuer/subject, CA constraints, self-signed status, selected Root CA, and chain contents. Use **Direct Root CA Profile** or **Intermediate CA Profile** only when you deliberately want to enforce that hierarchy. A manual selection that conflicts with the certificate issuer is reported as a failure instead of running the wrong trust model.

The concise summary shows role, identity, issuer, serial, readable UTC validity dates, remaining days, public-key/signature algorithms, constraints, Key Usage, EKU, DNS/IP SANs, key identifiers, and SHA-256 fingerprint. Results use the visible words **PASS**, **WARNING**, **FAIL**, **NOT RUN**, and **NOT APPLICABLE**, with explanations and corrective actions.

**Advanced OpenSSL Details** is collapsed by default and contains full certificate/CSR diagnostics only when expanded. RSA modulus and signature blocks never appear in the concise summary. Private-key PEM is never displayed, copied, or exported.

Use **Copy Summary**, **Copy SHA-256 Fingerprint**, or **Copy Advanced Details** from the single Copy row. The separate Export row contains **Export Concise Inspection Report** and **Export Full Technical Report**. Reports are redacted and contain no passphrases, passwords, private-key material, or temporary secret-file paths. All OpenSSL inspection and validation work runs in a retained background worker so the GUI remains responsive.

For exact CA, server, client, CSR/key, chain, and PKCS#12 testing procedures, expected statuses, and corrective actions, see [CERTIFICATE_INSPECTOR_GUIDE.md](CERTIFICATE_INSPECTOR_GUIDE.md).

### Certificate Library

Purpose: provides the organised in-app inventory for profiles held in the encrypted
vault. Persistent profiles are not ordinary browseable folders. They are sealed in:

```text
~/.local/share/rmqtt-tls-manager/vault/managed-vault.rtv
```

On first launch, create a master password; later launches require it before the vault
is unlocked. Existing legacy `~/Documents/TLS` or `~/Documents/RMQTT-TLS` profiles
can be strictly migrated: encrypted recovery verification completes before an
eligible plaintext migration source is removed.

The pane scans manifest-based profiles in the private unlocked runtime workspace. It
groups profiles by type, lists recognised certificate/key/CSR/PKCS#12/report files,
and shows non-sensitive metadata. It never displays private-key contents. Physical
runtime paths are implementation details and disappear during normal shutdown.

Certificate Authorities are further grouped into **Root CA Profiles** and
**Intermediate CA Profiles**. Their manifests expose only non-sensitive hierarchy
metadata such as CA type, subject, issuer, self-signed relationship, path length,
parent profile, chain files, expiry, and key size.

#### Selecting managed files in other panes

Use **Library…** beside a supported profile or certificate field to open the internal
Vault Browser. It lists Root CAs, Intermediate CAs, server profiles, client profiles,
and their recognised files directly from the currently unlocked vault. A selected
item appears as a logical reference such as
`Certificate Library / Server Certificates / Production Broker / server.crt`;
the application resolves the private runtime path internally for OpenSSL operations.

Use **External…** only when the profile or file exists outside the application—for
example, a third-party certificate, a legacy Documents profile, or removable-media
input. External selection does not silently copy or delete the source. Use the CA
import workflow when an external authority should become a managed Library profile.
When the application closes, its private runtime workspace is removed and only the
authenticated encrypted vault remains.

Actions:

- **Refresh Library:** rescans the selected managed root.
- **Download selected profile(s):** use Ctrl-click or Shift-click to select one or
  more profiles, then choose an external destination. Complete decrypted profile
  folders are copied after a sensitive-material confirmation. Existing destination
  folders are never overwritten.
- **Inspect Selected Certificate:** shows concise public certificate inspection data below the action row. Private-key contents are never displayed.
- **Display PEM:** displays selected PEM certificate, CSR, or key material below the actions when that file type is supported. Private-key display is an explicit sensitive action; do not expose or copy it unnecessarily.
- **Copy PEM:** copies the currently displayed PEM to the clipboard. The confirmation collapses automatically.
- **Delete Selected Profile:** permanently deletes the selected profile directory and every generated file inside it after explicit confirmation. Selecting a child file targets its parent profile. The app refuses outside-library, category-root, manifest-less, or symbolic-link targets and displays a red deletion toast after completion.

The Library is an index over the currently unlocked encrypted vault. Clearing History
neither deletes files nor removes profiles from the managed Library.

Profile deletion is separate from clearing History and cannot be undone. Back up any CA or certificate material that must be retained before confirming deletion.

#### Recommended organisation

Use a separate logical profile directory for every CA, server, client, or deployment bundle. Inside the unlocked vault the workspace is organised as:

```text
TLS/certificate-authorities/<safe-ca-common-name>/
TLS/server-certificates/<safe-server-common-name>/
TLS/client-certificates/<safe-client-common-name>/
TLS/rmqtt-tls-pane-exports/
TLS/exports/
```

The app derives the final safe profile directory automatically as you type each certificate Common Name. Examples:

```text
certificate-authorities/internal-rmqtt-ca/
server-certificates/staging-broker/
client-certificates/monitoring-client/
rmqtt-tls-pane-exports/rmqtt-tls-pane-staging-broker/
```

Do not reuse a non-empty profile directory. This prevents unrelated keys and certificates from being merged.

#### Finding a generated certificate

1. Open **Certificate Library**.
2. Click **Refresh Library**.
3. Expand the appropriate category and profile.
4. Select a file and use **Inspect Selected Certificate** or **Display PEM**.
5. To obtain an intentional external copy, select one or more profiles and click
   **Download selected profile(s)**.

Do not attempt to browse `managed-vault.rtv` as a directory; it is an encrypted
container. In other panes, use **Library…** to select managed profiles and files.

#### Finding older or custom-location outputs

The Library intentionally discovers only manifest profiles inside the encrypted vault.
For a legacy or third-party profile elsewhere, use **External…** in Certificate
Inspector. To bring an existing CA into the managed Library, use **Validate and Add
Existing CA to Library**. The app does not search the entire home directory because a
broad search could be slow and expose unrelated private material.

#### History versus certificate files

History contains only non-sensitive operation references and certificate metadata. Overview inventory counters are derived from Certificate Library manifests, not History. Clearing History:

- resets only the recorded-operation count shown in the Overview technical summary;
- leaves CA, server, client, and expiry counters unchanged;
- does not delete a CA, certificate, key, bundle, or managed directory.

Certificate files are deleted only when the administrator explicitly selects a
managed profile and confirms **Delete Selected Profile**.

### RMQTT TLS Pane Export

Purpose: preferred workflow for preparing a server certificate for manual upload. It never connects to the Admin Dashboard.

1. Select a managed **Server Certificate Profile** from Certificate Library, or use
   the external-directory browser as a fallback.
2. Choose **MQTTS**, **WSS**, **Both MQTTS and WSS**, or **General RMQTT TLS**. This is guidance/manifest/history metadata only.
3. Choose the export destination and optional safe ZIP.
4. Click **Check RMQTT TLS Pane Compatibility**.

There is no separate profile-name field: the Common Name and manifest profile name
determine the bundle name. Listener selection never configures RMQTT.

The readiness view detects Direct Root or Root → Intermediate → Server from manifest hints plus X.509 issuer/subject, CA constraints, and self-signed properties. It displays certificate identity, SANs, validity, key size, fingerprint, separate issuing/complete-chain checks, both chain-order checks, and the exact TLS Pane upload mapping.
For an Intermediate-signed server, `ca.crt` remains the issuing Intermediate certificate, `ca-chain.crt` contains Intermediate then Root, and `server-fullchain.crt` contains Server then Intermediate only. The displayed upload mapping uses `ca-chain.crt` for the TLS Pane CA field, `server-fullchain.crt` for its server-certificate field, and `server.key` for its private-key field. Root/Intermediate private keys, CSRs, passphrases, configuration files, and temporary files are excluded.

The checker verifies CA/server/key parsing, PEM types/formatting, current CA/leaf validity, certificate/key match, CA verification, `CA:FALSE`, `serverAuth`, SAN presence, key details, fingerprints, key mode `0600`, optional chain order, and absence of CA keys/temp/config/log/history files. It displays SANs, expiry, key details, fingerprints, exact planned files, and either **Ready for RMQTT TLS Pane** or corrective guidance.

Export remains disabled until readiness is **Ready for RMQTT TLS Pane** and requires confirmation because the bundle contains `server.key`. Direct-Root bundles retain the simpler `ca.crt`, `server.crt`, and `server.key` layout. Intermediate bundles additionally include `root-ca.crt`, `ca-chain.crt`, and validated `server-fullchain.crt`. ZIP output and private keys use restrictive permissions.

Manual upload: open the RMQTT Admin Dashboard, open System → TLS or the relevant TLS Pane, select MQTTS/WSS, upload `ca.crt`, `server.crt`, and `server.key`, review subject/SANs/issuer/expiry, apply the pending Dashboard workflow, then test from a controlled client. The app has not uploaded, activated, restarted, or modified RMQTT or Docker.

### Export Bundles

Purpose: creates a platform-neutral directory and optional ZIP for manual deployment,
download, or distribution. In the Deployment navigation group this general exporter
appears above the specialised RMQTT exporter.

- **Bundle type:** server deployment or client certificate.
- **Generated certificate profile:** select a managed profile with **Library…**, or use **External…** for a profile stored outside the encrypted vault.
- **Export destination:** parent directory for the new bundle.
- **Client safe name:** optional bundle-directory override. When blank, the profile
  name/Common Name from `manifest.json` is used; unsafe characters are sanitised.
- **Include client.p12:** includes `client.p12` in a client bundle when it exists.
- **Also create ZIP:** produces a ZIP alongside the directory.

General server bundle directories use `tls-server-<safe-profile-name>` and contain
`ca.crt`, `server.crt`, `server.key`, `manifest.json`,
`certificate-details.txt`, and `README.txt`. Intermediate-issued profiles also
include available `root-ca.crt`, `ca-chain.crt`, and `server-fullchain.crt`. Client
directories use `tls-client-<safe-profile-name>` and contain `ca.crt`, `client.crt`,
`client.key`, optional `root-ca.crt`, `ca-chain.crt`, and `client.p12`, plus manifest,
details, and README. These bundles are platform-neutral; use the dedicated RMQTT pane
only when RMQTT readiness validation and listener metadata are required.

The pane shows the planned file list before export, hides client-only controls for
server bundles, and keeps export disabled until source and destination directories
are supplied. After success, **Open Export Directory** opens the completed bundle.
Private keys, PKCS#12 files, and ZIP archives use mode `0600`; public bundle files
use mode `0644`. Symbolic-link inputs and targets are rejected, and publication is
staged on the destination filesystem to avoid partial or cross-device moves.

These are transport/download bundles rather than automatic
installation packages. Determine which trust-chain file the target expects,
whether it wants a separate leaf certificate or full chain, whether it supports
an encrypted private key, and which account must own/read the deployed key.

`ca.key` is never included. Existing targets are not overwritten silently.

### History

Purpose: displays non-sensitive records of successful certificate operations.

Columns show operation type, profile, timestamp, result, output directory, and expiry. **Clear All History** requires confirmation and removes only history metadata. It does not delete generated certificates or keys.

### Settings

Purpose: stores non-sensitive application preferences using Qt settings.

- **Appearance:** System, Light, or Dark. Dark is the default. The top-right icon provides a faster Light/Dark toggle.
- **Protected managed workspace:** displays the fixed private application workspace.
- **Confirm before overwrite:** overwrite-safety preference.
- **Automatically open export directory:** export convenience preference.
- **Show advanced OpenSSL details:** technical-display preference.
- **Expiry thresholds:** comma-separated warning thresholds, default `90,60,30,14,7`.
- **Prefer Intermediate CA for leaf signing:** keeps the recommended issuing hierarchy prominent.
- **Warn on direct Root CA leaf signing:** shows the security warning without blocking supported legacy issuance.
- **Save Settings:** persists non-sensitive preferences and verifies private workspace permissions.
- **Reset Settings:** restores non-sensitive defaults, including Dark appearance.

No password or passphrase field is stored here.

#### Password recovery

After first-time master-password creation, the app displays a personal recovery key.
Save it securely outside the computer. On the login screen, select **Forgot Password?**
and choose **Personal recovery key**, enter the key, then create a new master password.

Settings → Password recovery supports:

- **Generate New Recovery Key:** rotates the key and invalidates the previous one.
- **Save Security Questions:** configure exactly five different questions and answers.

#### Change master password

Settings also provides a separate **Change master password** section:

1. Enter the current master password.
2. Enter a new master password containing at least 10 characters.
3. Confirm the new password.
4. Select **Change Master Password**.

The current password must be correct, the confirmation must match, and the new
password must differ from the current password. Changing the password replaces
only the protected password envelope: the encrypted certificate vault, personal
recovery key, configured security questions, certificates, and history remain
unchanged. All three password fields are masked, support the show/hide control,
and are cleared after the operation.

When security questions are configured, **Forgot Password?** also offers that method.
All five answers must be correct. Answers are case-normalised and whitespace-normalised,
but are never stored as plaintext. Losing the master password, recovery key, security
answers, and encrypted backup passphrase means the vault cannot be recovered.

### Backup & Restore

Purpose: creates portable encrypted backups for recovery and transfer to another
TLS Certificate Manager installation.

To create and download a backup:

1. Enter and confirm a dedicated backup passphrase.
2. Select **Create Encrypted Backup**.
3. After successful verification, select **Download Backup File**.
4. Choose an external destination and retain the `.rtb` file securely.

To restore:

1. Select the encrypted `.rtb` backup.
2. Enter the backup passphrase.
3. Select **Import and Restore Backup** and confirm.
4. Refresh Certificate Library after success.

The backup uses password-derived AES-256 encryption with HMAC-SHA-256 authentication.
Incorrect passwords and modified files are rejected. Restore adds complete profiles but
never overwrites an existing profile directory. The backup passphrase is never stored
and cannot be recovered.

### About

Shows the application version, developer, licensing, general offline private-PKI
capabilities, specialised RMQTT workflow, and manual-deployment boundaries.

## 5. Recommended end-to-end workflow

### Step 1 — Create or import the CA

1. Open **Certificate Authority**.
2. Enter a distinctive CA Common Name and optional organisation fields.
3. For a Root CA, keep the initial RSA `4096` and `3650` days unless your policy requires direct edits. For an Intermediate CA, the initial values are RSA `3072` and `1825` days.
4. Use a strong, unique passphrase and store it in an approved password manager.
5. Review the read-only managed profile directory derived from the Common Name, then create the CA. If it already contains a profile, choose a distinct Common Name rather than overwriting it.
6. Back up `root-ca.crt` and encrypted `root-ca.key` separately and securely. Preserve legacy `ca.crt`/`ca.key` names only for existing profiles.

### Step 2 — Create a server certificate

1. Open **Server Certificate**.
2. Select the CA certificate and key generated in Step 1.
3. Enter the CA passphrase.
4. Set the Common Name and enter all real DNS/IP SANs, one per line.
5. Review the Common Name-derived managed profile directory and generate the certificate.
6. Open **Certificate Inspector**, choose **Server Certificate Files**, and load the generated server profile directory.
7. Click **Run Complete Test**, then confirm CA verification, certificate/key match, SAN, purpose, validity, and permissions results.

### Step 3 — Create client identities when required

1. Open **Client Certificate**.
2. Select the issuing CA files and enter the CA passphrase.
3. Enter a unique Common Name and MQTT Client Identifier. The Common Name is also the managed profile name.
4. Decide whether the target client supports encrypted private keys.
5. Enable PKCS#12 when the target imports `.p12`/`.pfx` files.
6. Generate the files, load the client profile in **Certificate Inspector**, click **Run Complete Test**, and securely distribute only the required client files.

### Step 4 — Export and deploy manually

1. Open **Export Bundles**.
2. Choose the bundle type and the generated source directory.
3. Choose an export destination and optional ZIP.
4. Review `certificate-details.txt`, `manifest.json`, and `README.txt`.
5. Compare fingerprints through a trusted channel.
6. Copy/upload only the files required by the target platform.
7. Confirm that `ca.key` is absent before distribution.

## 6. Troubleshooting

- **Generate button disabled:** complete every required field and correct validation errors. Server certificates require at least one valid SAN.
- **OpenSSL missing:** install OpenSSL through the operating system's normal administration process, then restart the app.
- **Unable to read key:** confirm the file and passphrase. The app does not remember passwords.
- **Certificate/key mismatch:** the selected certificate and key contain different public keys; select the correct pair.
- **Chain verification failed:** select the correct issuing CA and required intermediate chain.
- **Invalid purpose:** use a `serverAuth` certificate for servers, `clientAuth` for clients, and `CA:TRUE` only for authorities.
- **Output directory not empty:** choose a new directory. Existing files are protected from silent overwrite.
- **Hostname validation failure after deployment:** regenerate the server certificate with the exact DNS name or IP used by the client in its SAN list.
- **Service cannot read server key:** verify file ownership and `0600` permissions for the account running the service.

## 7. Operational recommendations

- Prefer RSA-3072 for general internal use unless organisational policy specifies otherwise.
- Use shorter leaf-certificate lifetimes than CA lifetimes and renew before expiry.
- Issue separate client certificates for separate devices/users; do not share one private key broadly.
- Keep CA signing operations on a controlled workstation.
- Verify certificate fingerprints before deployment.
- Revoke and replace certificates after suspected key exposure. This version does not manage CRLs or OCSP; follow the organisation's PKI incident process.
- Test certificates in a non-production environment before controlled production deployment.

## 8. Platform deployment checklist

Before using a generated profile outside RMQTT:

1. Confirm that the target accepts PEM and the generated RSA size.
2. Confirm whether its trust field expects a Root CA, an Intermediate/Root trust
   bundle, or a platform-specific trust-store import.
3. Confirm whether its server field expects `server.crt` or a leaf-first
   `server-fullchain.crt`.
4. Confirm that the deployed hostname/IP exactly matches a server SAN.
5. Confirm whether the service can read an encrypted private key. Server keys
   are unencrypted by default for unattended startup.
6. Apply restrictive ownership and permissions to every private key.
7. Follow the target's documented configuration, reload/restart, and rollback process.
8. Test trust, hostname validation, expiry, and mTLS from a controlled client.

The application prepares and validates certificate material; it does not certify
that every third-party platform is configured correctly.
