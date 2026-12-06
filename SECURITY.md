## Security Policy

### Reporting Vulnerabilities

If you discover any security vulnerabilities, please report them responsibly.

Send detailed vulnerability reports to:

Email: w4nn4d133@gmail.com

OpenPGP Fingerprint:
`DEBE5591C54E947279C14A6BF53D272DA9ADAF98`

Public Key:
https://keys.openpgp.org/vks/v1/by-fingerprint/DEBE5591C54E947279C14A6BF53D272DA9ADAF98

Alternatively, you may submit your report through our official advisory channel (if available).

### Guidelines for Reporting

Please include:

- A clear description of the vulnerability
- Steps to reproduce the issue
- Proof-of-Concept (PoC), if possible
- The potential security impact
- Affected versions/components

We appreciate responsible disclosure and will work to validate and address legitimate security issues promptly.

## Deployment boundaries

AegisTrace Admin is intended for local operation at `127.0.0.1:8080`. Treat its state directory as credential storage. Use a separate Access service identity for each operator workstation when individual audit attribution is required. The Worker validates Access assertions and uses independent revocable device credentials. Production validation should use an isolated Cloudflare test deployment before release.
