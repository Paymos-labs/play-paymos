# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `play-paymos`, please report it privately to **security@paymos.io**.

Please include:

- A clear description of the issue and affected component (`PaymosWebhookAction`, `PaymosWebhookVerifier`, `PaymosSigner`, `PaymosRedactor`, `PaymosCheckoutUrlValidator`, or `PaymosConfig`).
- Steps to reproduce or a minimal failing test case.
- Potential impact and any suggested remediation.

Do **not** open a public GitHub issue for undisclosed security vulnerabilities. We acknowledge reports within 2 business days and coordinate responsible disclosure once a fix is released.

## Security Design Guarantees

- **Single Canonical API Host:** Outbound API signing and configuration strictly lock the origin to `https://api.paymos.io` (both Production and Sandbox are distinguished strictly by API key prefix `pk_live_*`/`rk_live_*` vs `pk_test_*`/`rk_test_*`). Cleartext loopback (`http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>`) is rejected unless `paymos.allow-insecure-loopback = true` is explicitly configured for automated tests.
- **Constant-Time Webhook Verification & Zero Secret-Presence Oracle:** `PaymosWebhookAction` and `PaymosWebhookVerifier` enforce the streaming `1 MiB` payload limit, `POST`-only method check (`405` + `Allow: POST`), `Content-Encoding` identity check (`415`), legacy/duplicate header rejection (`400`), signature syntax check (`t={unix},v1={64-lower-hex}`), and replay skew window (`0..86400s`) before secret validation, execute constant-work dummy HMAC verification when a secret is missing or invalid, and compare all `(secret, v1)` pairs with `MessageDigest.isEqual` without early exit.
- **Strict Hosted Checkout Allowlist:** `PaymosCheckoutUrlValidator` accepts only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` with safe identifier segments (`1..128` ASCII `[A-Za-z0-9_-]`), rejecting query strings, fragments, percent escapes, ports, userinfo, and embedded credential prefixes.
- **Linear-Time Fail-Closed Secret Redaction:** `PaymosRedactor` scans raw, multi-pass decoded (up to 6 passes), and control-stripped views in `O(N)` time, redacts secrets in `PaymosConfig.toString()` and `SignedRequest.toString()`, and fails closed to `[REDACTED]` on deeply nested escape evasion or residual sensitive tokens.
- **RFC 9457 Problem Details:** All HTTP error responses produced by `PaymosWebhookAction` use `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, never echoing internal exceptions or credentials.
