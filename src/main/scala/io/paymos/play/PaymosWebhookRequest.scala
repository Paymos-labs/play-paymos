package io.paymos.play

import io.paymos.play.core.PaymosWebhookVerifier
import play.api.mvc.{Request, WrappedRequest}

/** Play `WrappedRequest` carrying a cryptographically verified Paymos webhook event,
  * the exact signed UTF-8 raw payload bytes, verification metadata, and replay-deduplication flag.
  */
final class PaymosWebhookRequest[A](
    val event: PaymosWebhookVerifier.PaymosWebhookEvent,
    private val rawBodyBytes: Array[Byte],
    val verification: PaymosWebhookVerifier.VerificationResult,
    val isDuplicate: Boolean,
    request: Request[A]
) extends WrappedRequest[A](request):

  /** Returns a defensive copy of the exact raw wire payload bytes verified against `X-Webhook-Signature`. */
  def rawBody: Array[Byte] = rawBodyBytes.clone()

  /** Exact length of the verified raw webhook payload in bytes. */
  def rawBodyLength: Int = rawBodyBytes.length
