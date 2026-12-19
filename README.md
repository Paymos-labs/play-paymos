# play-paymos

Official **Play Framework 3.0+ (Scala 3.3+ LTS / JDK 17 & 21)** module for the [Paymos](https://paymos.io) Merchant API v1.

Provides fail-closed HOCON configuration (`PaymosConfig`), Guice runtime DI (`PaymosModule`) and compile-time DI (`PaymosComponents`), a hardened constant-time `PaymosWebhookAction` (`ActionBuilder[PaymosWebhookRequest, RawBuffer]`) with streaming `1 MiB` payload limits and automatic replay-cache rollback, canonical HMAC-SHA256 outbound request signing (`PaymosSigner`), strict Hosted Checkout URL allowlisting (`PaymosCheckoutUrlValidator`), RFC 9457 Problem Details (`PaymosProblemDetails`), and linear-time fail-closed secret redaction (`PaymosRedactor`).

> **About Paymos:** Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. It accepts **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places) and gold-backed **`XAUT`** (6 invoice decimal places, strictly separate from stablecoins) across **13 mainnet deposit networks** (**11 withdrawal and Payment Channel networks**; `NEAR` and `SUI` are deposit-only), invoicing in **45 ISO 4217 fiat currencies** or supported crypto assets, with a **1.0%** standard incoming processing fee (down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed network fee only).

---

## Requirements

- **Scala:** `3.3+` LTS (built and tested with Scala `3.3.4`)
- **Play Framework:** `3.0+` (tested against Play `3.0.6`)
- **JDK:** `17` or `21`

## Installation

Add `play-paymos` to your `build.sbt`:

```scala
libraryDependencies += "io.paymos" %% "play-paymos" % "1.0.0"
```

`PaymosModule` auto-registers via `reference.conf` (`play.modules.enabled += "io.paymos.play.PaymosModule"`). For Play applications using compile-time dependency injection (`BuiltInComponentsFromContext`), mix in `io.paymos.play.PaymosComponents`.

---

## Configuration (`application.conf`)

Both Production and Sandbox use the **single canonical API host** `https://api.paymos.io`. Environment selection is determined strictly by API key prefix (`pk_live_*` / `rk_live_*` vs `pk_test_*` / `rk_test_*`).

```hocon
paymos {
  # Single shared API host for both Production and Sandbox
  api-base-url = "https://api.paymos.io"
  allow-insecure-loopback = false

  # Optional outbound Merchant API credentials (must share live/test environment)
  api-key = ${?PAYMOS_API_KEY}
  api-secret = ${?PAYMOS_API_SECRET}

  webhook {
    # Primary webhook signing secret (whsec_*)
    secret = ${?PAYMOS_WEBHOOK_SECRET}
    # Optional previous secret during zero-downtime secret rotation (whsec_*)
    previous-secret = ${?PAYMOS_WEBHOOK_PREVIOUS_SECRET}
    # Replay window in seconds (0..86400; 0 explicitly allowed)
    tolerance-seconds = 300
    # Streaming body limit in bytes (default 1 MiB)
    max-body-bytes = 1048576
    # Reject unknown event_type values when true
    require-known-event-type = false

    replay-cache {
      enabled = true
      max-entries = 10000
      ttl-seconds = 86400
    }
  }
}
```

`PaymosConfig` fails closed at startup on untrusted origins, malformed key/secret prefixes, live/test credential mismatches, widget keys (`wgt_*`), or out-of-range tolerances, and `PaymosConfig.toString` redacts all secrets (`[REDACTED]`) and masks API keys (`pk_test_****`).

---

## Verifying Webhooks (`PaymosWebhookAction`)

Inject `PaymosWebhookAction` into any Play controller. It verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) over exact raw wire bytes `{t}.{raw_utf8_body}` in constant time across all `(secret, v1)` pairs with zero secret-presence or timing oracles:

```scala
package controllers

import io.paymos.play.{PaymosWebhookAction, PaymosWebhookRequest}
import javax.inject.{Inject, Singleton}
import play.api.libs.json.Json
import play.api.mvc.{AbstractController, Action, ControllerComponents, RawBuffer}
import scala.concurrent.{ExecutionContext, Future}

@Singleton
class PaymosWebhookController @Inject() (
    cc: ControllerComponents,
    paymosWebhook: PaymosWebhookAction
)(using ec: ExecutionContext)
    extends AbstractController(cc):

  def receive: Action[RawBuffer] = paymosWebhook.async { (request: PaymosWebhookRequest[RawBuffer]) =>
    if request.isDuplicate then
      Future.successful(Ok(Json.obj("received" -> true, "duplicate" -> true)))
    else
      val event = request.event
      event.eventType match
        case "invoice.paid" | "invoice.paid_over" =>
          val invoiceId = (event.dataAsPlayJson \ "invoice_id").asOpt[String]
          // Fulfill order idempotently; returning 5xx or a failed Future automatically
          // rolls back the replay cache entry so Paymos retries succeed.
          Future.successful(Ok(Json.obj("received" -> true, "invoice_id" -> invoiceId)))
        case _ =>
          Future.successful(Ok(Json.obj("received" -> true)))
  }
```

Route in `conf/routes`:

```text
POST   /webhooks/paymos   controllers.PaymosWebhookController.receive
```

### Enforced HTTP Responses (RFC 9457 Problem Details)

Every error response from `PaymosWebhookAction` uses `Content-Type: application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`:

| Condition | HTTP Status | Problem `code` | Notes |
| --- | --- | --- | --- |
| Non-`POST` HTTP method | `405` | `method_not_allowed` | Includes `Allow: POST`; rejected before reading body |
| Non-identity `Content-Encoding` (e.g. `gzip`, `identity, gzip`) | `415` | `unsupported_media_type` | Case-insensitive comma-list-aware; rejected before reading body |
| Legacy alias signature header or duplicate `X-Webhook-Signature` | `400` | `invalid_signature_header` / `duplicate_signature_header` | Rejected before reading body |
| Payload exceeds `max-body-bytes` (`1 MiB` default) | `413` | `payload_too_large` | Enforced via `Content-Length` fast-fail and in-memory `PlayBodyParsers.maxLength` + `PlayBodyParsers.raw` (zero `/tmp` disk spill) |
| Missing/malformed signature, timestamp skew, missing/invalid secret, or signature mismatch | `401` | `invalid_signature` | Uniform envelope + constant-work dummy HMAC (zero secret-presence oracle) |
| Invalid UTF-8, malformed/duplicate-key/deep JSON (`> 32`), or invalid envelope | `400` | `invalid_payload` | Strict RFC 8259 validation |

### Custom Replay Store (Redis / SQL)

Bind your own `PaymosReplayStore` in Guice (or override `paymosReplayStore` in `PaymosComponents`) to deduplicate webhook deliveries across multiple Play nodes:

```scala
import io.paymos.play.PaymosReplayStore
import scala.concurrent.Future

class RedisPaymosReplayStore(/* redis client */) extends PaymosReplayStore:
  override def tryAcquire(eventId: String): Future[Boolean] = ???
  override def release(eventId: String): Future[Unit] = ???
  override def hasSeen(eventId: String): Future[Boolean] = ???
```

---

## Signing Outbound Merchant API Requests (`PaymosSigner`)

`PaymosSigner` implements the canonical Paymos Merchant API v1 `HMAC-SHA256` signature format (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp`), empty-body `""` hashing, RFC 3986 encode-before-sort query canonicalization, and 6-pass percent-decoded route/role/environment validation:

```scala
import io.paymos.play.core.{PaymosCheckoutUrlValidator, PaymosSigner}
import java.nio.charset.StandardCharsets
import java.time.Instant

val body = """{"project_id":"prj_1","amount":"47.00","currency":"USD","external_order_id":"ord-1"}"""
val signed = PaymosSigner.signRequest(
  apiKey = sys.env("PAYMOS_API_KEY"),
  apiSecret = sys.env("PAYMOS_API_SECRET"),
  method = "POST",
  path = "/v1/invoices",
  body = body.getBytes(StandardCharsets.UTF_8),
  timestampSeconds = Instant.now().getEpochSecond
)

// Validate Hosted Checkout redirect URLs strictly before redirecting customers:
val safeCheckoutUri = PaymosCheckoutUrlValidator.validateCheckoutUrl(
  "https://checkout.paymos.io/invoice/inv_orders_live_1"
)
```

---

## Supported Assets, Networks & Currencies (`PaymosCatalog`)

- **4 stablecoins (2 invoice decimal places):** `USDT`, `USDC`, `USD1`, `DAI`
- **1 gold-backed asset (6 invoice decimal places, strictly separate from stablecoins):** `XAUT`
- **13 mainnet deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
- **11 withdrawal & Payment Channel networks:** all except `NEAR` and `SUI` (deposit-only)
- **45 ISO 4217 fiat currencies:** 4 zero-decimal (`JPY`, `KRW`, `VND`, `CLP`), 2 three-decimal (`BHD`, `KWD`), and 39 two-decimal currencies
- **9 canonical `InvoiceStatus` wire values** and **18 canonical webhook event types**

---

## Development & Verification

```bash
sbt test
```

The test suite pins `src/test/resources/contract.json` and verifies all 20/20 canonical signing, webhook, refund, product-line-item, and Problem Details conformance vectors alongside real Play `FakeRequest`/`Action` execution and hostile redactor regression tests.

## Documentation & Links

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Supported Assets, Networks & Currencies](https://paymos.io/docs/supported-currencies)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)

## License

MIT — Copyright (c) 2026 Paymos Labs. Maintainer: Alex Volkov (`alex@paymos.io`). Support: `support@paymos.io`. Security disclosures: `security@paymos.io`.
