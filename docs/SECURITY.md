# Security Model

## Scope

TLS Certificate Manager is an offline private-PKI utility. It creates and manages
certificate material but does not deploy it automatically. Administrators remain
responsible for endpoint configuration, file ownership, service accounts, secure
transfer, activation, testing, and rollback.

## Privacy and network behaviour

The application has no telemetry, analytics, advertising, account system, remote API,
cloud CA, or background update checker. Certificate, private-key, vault, recovery,
history, and configuration data are not sent over the network. Certificate operations
use the local OpenSSL executable. Any network activity performed by an administrator
to download the application, Python dependencies, or operating-system packages occurs
outside the application itself.

TLS Certificate Manager does not automatically modify RMQTT, Docker, target services,
operating-system trust stores, or listener configuration. All deployment exports are
explicit and manual.

## Trust boundary

The application protects its managed vault from casual filesystem access and from
other unprivileged operating-system accounts through encryption and Linux
permissions. It cannot protect secrets from:

- the same Linux account while the application is unlocked;
- root or an equivalent system administrator;
- compromised kernels, debuggers, memory inspection, screen capture, or malware;
- plaintext deployment bundles after they are exported;
- weak passwords, disclosed recovery keys, or disclosed backup passphrases.

This is not an HSM, hardware-backed keystore, or multi-user access-control system.

## Authentication and recovery

- First launch requires a master password of at least 10 characters.
- Password verification uses scrypt with a random salt.
- The master password is not stored.
- Changing the password rewraps the existing vault key; it does not reissue or
  relocate certificate profiles.
- A personal recovery key is generated during initial setup.
- Recovery-key rotation invalidates the previous key immediately.
- Optional recovery requires five distinct security questions and all five correct
  answers.
- Recovery keys and answers are not stored as plaintext.

Store the recovery key separately from the computer. Security questions are less
resistant to guessing than a random recovery key and should be treated as a
secondary mechanism.

## Vault protection

Managed profiles are sealed using AES-256-CTR with HMAC-SHA-256 authentication.
While the vault is unlocked, certificate panes access managed profiles through the
application-only Vault Browser. Forms display logical Library references rather than
the private temporary workspace path. External filesystem selection remains a
separate, explicit action.
The application verifies recovery of the encrypted data before deleting a migrated
plaintext source. When unlocked, data is recovered into a private mode-`0700`
runtime directory and resealed during normal shutdown.

An unexpected termination can leave runtime cleanup to the next application
startup. The owning account may still inspect its own runtime files while unlocked.

## OpenSSL execution

- Commands use argument arrays and never use `shell=True`.
- Commands have explicit timeouts and captured output.
- Raw secret-bearing commands are not logged.
- Passphrases use protected input mechanisms rather than command-preview text.
- Temporary secret files use random names, private directories, and restrictive
  permissions, and are removed during success and error cleanup.
- User-facing diagnostics are concise; technical details are redacted.

## File security

| Material | Expected mode |
|---|---:|
| Managed private directory | `0700` |
| Private key | `0600` |
| PKCS#12 file | `0600` |
| Encrypted backup | `0600` |
| ZIP deployment bundle | `0600` |
| Public certificate | `0644` |
| Manifest and report | `0644` |

Sensitive publication uses private staging and complete-directory replacement.
Symlinked sensitive inputs or targets, traversal, absolute archive entries, and
unsafe ZIP entries are rejected.

## Metadata and logging

History, settings, manifests, reports, command previews, and application logs must
not contain:

- passwords or passphrases;
- recovery keys or security answers;
- private-key PEM content;
- PKCS#12 passwords;
- secret temporary-file paths;
- unredacted secret command arguments;
- complete environment dumps.

History records non-sensitive operation type, profile name, result, output location,
fingerprints, expiry, readiness, and error category.

## Certificate security

- CA private keys are encrypted.
- Server keys are unencrypted by default for unattended service startup and must
  remain protected by filesystem and deployment-platform permissions.
- Client keys may be encrypted.
- Serial numbers are cryptographically random positive values.
- Root CA keys should be stored offline or on a tightly controlled host.
- Routine leaf issuance should use an Intermediate CA.
- CA private keys are excluded from RMQTT deployment bundles.
- CA private keys are excluded from general server/client deployment bundles.

## Backups and exports

Portable `.rtb` backups are encrypted with a dedicated passphrase that is not stored.
Losing the backup passphrase makes the backup unrecoverable. A backup should be
tested on a controlled installation before relying on it.

Downloaded profiles and deployment bundles are plaintext by design. Store and
transfer them securely and delete unnecessary copies. A bundle containing
`server.key` grants possession of the server identity.

The internal Vault Browser does not make the encrypted container mountable in the
operating-system file manager. It resolves managed material only while the
application is unlocked. Use Certificate Library download or an export workflow
when an intentional plaintext copy is required outside the application.

## Production guidance

For high-value production PKI:

- keep the Root CA offline;
- use dedicated Intermediate CAs;
- use a password manager for recovery and backup secrets;
- maintain multiple verified encrypted backups;
- restrict the workstation and Linux account;
- monitor certificate expiry;
- test renewals and rollback before deployment;
- consider an HSM or enterprise CA when stronger key isolation or multi-user
  governance is required.
