# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.3.x   | Yes       |
| 0.2.x   | Yes       |
| 0.1.x   | Yes       |
| < 0.1   | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in libsmx, please report it responsibly:

**Email**: [kintai@foxmail.com](mailto:kintai@foxmail.com)

**Please include**:
- Description of the vulnerability
- Steps to reproduce
- Affected versions
- Any potential impact assessment

**Response timeline**:

This project is maintained by an individual. No fixed response time is guaranteed. The author will handle all security reports as soon as possible, but cannot commit to specific timelines.

## Automated Dependency Audit

Dependency advisories are checked in two ways:

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| `ci.yml` | push / PR to `main` | Catch vulnerable dependencies introduced by a change |
| `security-audit.yml` | daily 03:00 UTC + manual dispatch | Catch new advisories published against an unchanged `Cargo.lock` |

The scheduled workflow runs `cargo audit`, writes the full output to the Actions run summary, attaches it as an artifact, and sends an email when `SMTP_*` / `AUDIT_MAIL_TO` secrets are configured. Without those secrets the audit still runs and the email step is skipped. Set the optional repository variable `AUDIT_MAIL_ON_SUCCESS=0` to receive mail only when a problem is found. Use the manual dispatch input `force_mail` to verify the notification path.

**Response when an audit alert arrives:**

1. Open the run link in the email and locate the affected crate and `RUSTSEC` identifier.
2. Confirm the resolved version in `Cargo.lock` — advisories may not apply to the version actually built.
3. Upgrade to the patched version; if no patch exists, record a mitigation and assess the affected feature flags (in particular `rustls-provider`).
4. Re-run `cargo audit` and `cargo test` locally, then close the alert. Advisory findings are treated as out-of-scope for private vulnerability reports (see below).

## Scope

The following areas are considered in-scope for security reports:

- **Timing side-channels**: Any operation whose execution time depends on secret data (private keys, plaintext, nonces)
- **Memory safety**: Buffer overflows, use-after-free, or uninitialized memory reads (note: this crate uses `#![forbid(unsafe_code)]`)
- **Key material leakage**: Private keys or intermediate secret values not properly zeroized
- **Cryptographic correctness**: Deviations from GB/T standards that weaken security guarantees
- **Authentication bypass**: Incorrect MAC/tag verification in GCM/CCM modes

## Out of Scope

- Performance issues that don't affect security
- Dependencies' vulnerabilities (report upstream)
- Attacks requiring physical access to the device

## Security Design

libsmx employs the following defenses:

- **Constant-time operations**: All secret-dependent code uses `subtle::ConstantTimeEq`, `ConditionallySelectable`, and fixed-iteration loops
- **No table lookups for S-boxes**: SM4 uses boolean circuit bitslice implementation to prevent cache-timing attacks
- **Automatic key zeroization**: All private key types derive `ZeroizeOnDrop`
- **No unsafe code**: `#![forbid(unsafe_code)]` is enforced at the crate level
- **Complete EC formulas**: SM2 point addition uses branch-free complete addition formulas (Renes-Costello-Batina 2016)

## Disclosure Policy

We follow coordinated disclosure. Please do **not** open public GitHub issues for security vulnerabilities.
