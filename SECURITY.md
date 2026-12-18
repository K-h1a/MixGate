# Security Policy

## Supported Versions

Security patches are actively released for the latest minor release series of MixGate.

| Version | Supported |
| :--- | :---: |
| Latest release (`v1.x`) | Yes |
| Development (`main`) | Best effort |

## Architectural Security Guarantees

- **Zero-Shell Agents:** `node_mix` and `mixel` expose a strict typed RPC allowlist over Mutual TLS 1.3 and never execute arbitrary shell commands from the Master panel.
- **Zero-Trust Enrollment:** Node enrollment uses single-use, 10-minute expiring `SHA-256` hashed tokens; agent private keys are generated locally and never leave the host.
- **Encryption at Rest:** Sensitive secrets (WireGuard keys, CA private keys, external panel tokens, Telegram tokens) are encrypted with `AES-256-GCM`; admin passwords use `Argon2id`.
- **Binary Integrity:** Official install and update scripts verify `SHA-256` checksums against release `checksums.txt` prior to replacing binaries.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately using GitHub Security Advisories on this repository, or email `security@mixgate.dev` with:

1. A clear description of the vulnerability and affected component (`master`, `node_mix`, `mixel`, `subserver`, or `web`).
2. Steps to reproduce or a minimal proof of concept.
3. Any suggested remediation.

We aim to acknowledge reports within 48 hours and coordinate a fix and disclosure timeline with you.
