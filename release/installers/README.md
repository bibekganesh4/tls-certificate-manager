# Ubuntu installer

The currently supported installation package is:

`linux/tls-certificate-manager-v1.0.0.tar.gz`

Extract the archive and run `install.sh`. The executable payload is deliberately not
directly executable inside the release; installation places it in the protected
per-user application directory and creates the Ubuntu desktop launcher.

Download `linux/SHA256SUMS.txt` with the archive and verify it before installation.
The installer checks OpenSSL and required Ubuntu runtime libraries. It reports missing
packages but does not request administrator privileges or change system packages.
