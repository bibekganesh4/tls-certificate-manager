# PKI Operations Guide

## Recommended hierarchy

Use one offline or tightly controlled Root CA and one routine issuing Intermediate CA:

```text
Root CA (pathlen:1)
└── Intermediate CA (pathlen:0)
    ├── Server certificates
    └── Client certificates
```

This limits routine exposure of the Root private key and simplifies replacement of
the issuing CA.

## Root CA

Default policy:

- RSA 4096
- 3650 days
- encrypted private key
- critical `CA:TRUE, pathlen:1`
- critical `keyCertSign, cRLSign`

Canonical files:

```text
root-ca.crt
root-ca.key
manifest.json
```

Back up the Root key and passphrase separately. Loss prevents future issuance;
disclosure compromises every certificate that relies on the Root.

## Intermediate CA

Default policy:

- RSA 3072
- 1825 days
- encrypted private key
- critical `CA:TRUE, pathlen:0`
- critical `keyCertSign, cRLSign`

Canonical files:

```text
intermediate-ca.crt
intermediate-ca.key
intermediate-ca.csr
root-ca.crt
ca-chain.crt
manifest.json
```

`ca-chain.crt` contains:

```text
Intermediate CA
Root CA
```

The app verifies Root signature, certificate/key match, CSR/key match, issuer
continuity, AKI/SKI relationship, validity, permissions, and chain order before
publishing the profile.

## Server certificates

Default policy:

- RSA 3072
- 180 days
- unencrypted private key
- critical `CA:FALSE`
- `digitalSignature`, `keyEncipherment`
- `serverAuth`
- at least one DNS or IP SAN

Enter SANs according to how clients connect:

- add the real DNS hostname;
- add an IP only if clients connect using that IP;
- use `localhost` and `127.0.0.1` only for local testing;
- do not rely on Common Name instead of SAN.

For Intermediate issuance, the profile includes the issuing CA, Root certificate,
trust chain, and leaf-first server full chain.

## Client certificates

Default policy:

- RSA 3072
- 180 days
- critical `CA:FALSE`
- `digitalSignature`, `keyEncipherment`
- `clientAuth`
- optional encrypted private key
- optional PKCS#12 bundle

The MQTT Client Identifier remains separate metadata from the certificate Common
Name. Client SANs are not mandatory.

## Chain definitions

### Trust bundle

`ca-chain.crt`:

```text
Intermediate CA
Root CA
```

### Server full chain

`server-fullchain.crt`:

```text
Server certificate
Intermediate CA certificate(s)
```

The Root CA is excluded from the server full chain by default and remains a separate
trust anchor.

## Renewal

Initial generation refuses an existing non-empty profile directory. Renewal should
be treated as a distinct controlled operation:

1. Review expiry thresholds.
2. Generate a new leaf certificate with the current real SANs.
3. Run the complete Inspector test.
4. Export to a new bundle.
5. Test in a controlled environment.
6. Deploy during an approved change window.
7. Retain rollback material until validation is complete.

Do not silently overwrite an active certificate profile.

## Revocation limitation

Version 1.0.0 does not provide CRL issuance, OCSP, or automated revocation
distribution. If a private key is compromised:

1. stop using the affected identity;
2. replace it with a new key and certificate;
3. remove trust or access at the target system;
4. use external CA tooling when formal revocation is required.

## Backup recommendations

- Keep at least two verified encrypted backups.
- Store backups separately from the workstation.
- Use a unique strong backup passphrase.
- Test restore on a controlled installation.
- Record CA ownership, purpose, expiry, and recovery procedures outside the app.
- Never include CA private keys in deployment bundles.

## Deployment checklist

- Certificate role matches the target.
- Subject and issuer are expected.
- SANs match client connection names.
- Certificate is currently valid.
- Key and certificate match.
- Chain validates to the intended Root.
- Server/client EKU is correct.
- Private-key permissions remain restrictive.
- Target-specific trust and full-chain mapping is confirmed.
- Deployment and rollback are tested.

## Export selection

Use **Export Bundles** for platform-neutral downloads. Intermediate-issued server
profiles include the available issuing CA, Root trust anchor, ordered trust bundle,
and leaf-first server full chain. Use **RMQTT TLS Pane Export** only when RMQTT-specific
readiness checks, listener metadata, and upload mapping are required. Neither workflow
deploys or activates certificates automatically, and neither includes CA private keys.
