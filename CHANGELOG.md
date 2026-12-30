# Changelog

All notable changes to `play-paymos` (`io.paymos:play-paymos_3`) are documented in this file.

## [Unreleased]

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-19

### Added

- Play Framework 3.0+ (Scala 3.3+ LTS / JDK 17 & 21) integration module `io.paymos.play.PaymosModule` and compile-time DI trait `io.paymos.play.PaymosComponents`.
- `PaymosConfig` HOCON configuration loader (`paymos.*`) with fail-closed validation and redacted `toString()`.
- `PaymosWebhookAction` (`ActionBuilder[PaymosWebhookRequest, RawBuffer]`) with streaming `1 MiB` cap via `PlayBodyParsers.raw`, `POST`-only enforcement (`405` + `Allow: POST`), case-insensitive comma-list `Content-Encoding` rejection (`415`), legacy alias and duplicate `X-Webhook-Signature` rejection (`400`), zero secret-presence/timing oracle verification (`401` RFC 9457 Problem Details), primary + rotated `previousWebhookSecret` support, and pluggable async `PaymosReplayStore` with automatic rollback on failed `Future` or `5xx` `Result`.
- `InMemoryPaymosReplayStore` thread-safe bounded insertion-ordered TTL replay cache and `NoopPaymosReplayStore`.
- Canonical `io.paymos.play.core` primitives:
  - `PaymosSigner` (HMAC-SHA256 `Authorization` + `X-Request-Timestamp`, empty-body `""` hash, RFC 3986 encode-before-sort query canonicalization, 6-pass percent-decode route/role/environment policy).
  - `PaymosWebhookVerifier` (constant-time non-short-circuiting HMAC-SHA256 verification across all `(secret, v1)` pairs, strict RFC 8259 JSON depth/duplicate-key/UTF-8 validation, envelope parsing).
  - `PaymosCheckoutUrlValidator` (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` strict allowlist, API origin lock, 6-pass path validation).
  - `PaymosProblemDetails` (RFC 9457 parser, serializer, and Play `Result` builder).
  - `PaymosCatalog` (4 stablecoins `USDT`/`USDC`/`USD1`/`DAI`, gold-backed `XAUT`, 13 deposit / 11 withdrawal networks, 45 ISO 4217 fiats, 9 `InvoiceStatus` wire values, 18 webhook events).
  - `PaymosRedactor` (`O(N)` fail-closed multi-pass redactor defending against escape evasion, ANSI/C0/C1/NUL splices, colon-separated auth schemes, and quoted Base64 tokens while preserving RFC 9110 challenges).
- Pinned canonical `contract.json` conformance vector suite covering all 20/20 vectors, real Play `FakeRequest`/`Action` integration tests, and hostile redactor regression tests.
