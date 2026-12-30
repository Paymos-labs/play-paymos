package io.paymos.play

import io.paymos.play.core.{PaymosCatalog, PaymosJson, PaymosProblemDetails, PaymosWebhookVerifier}
import java.time.Instant
import java.util.Locale
import javax.inject.{Inject, Singleton}
import org.apache.pekko.stream.Materializer
import play.api.libs.json.JsBoolean
import play.api.libs.streams.Accumulator
import play.api.mvc.{
  ActionBuilder,
  BodyParser,
  Headers,
  PlayBodyParsers,
  RawBuffer,
  Request,
  Result
}
import scala.concurrent.{ExecutionContext, Future}
import scala.util.{Failure, Success}
import scala.util.control.NonFatal

/** Play Framework 3.0 `ActionBuilder` for verifying incoming Paymos webhooks.
  *
  * Security & wire contract enforcement:
  *   1. Rejects non-POST requests with RFC 9457 `405 Method Not Allowed` + `Allow: POST`
  *      BEFORE reading the body.
  *   2. Rejects any non-identity `Content-Encoding` (case-insensitive comma-list-aware) with
  *      RFC 9457 `415 Unsupported Media Type` BEFORE reading the body.
  *   3. Rejects legacy/aliased signature headers and duplicate `X-Webhook-Signature` headers
  *      with RFC 9457 `400 Bad Request` BEFORE reading the body.
  *   4. Enforces a streaming `1 MiB` (configurable `paymos.webhook.max-body-bytes`) body cap via
  *      `PlayBodyParsers.maxLength` wrapping in-memory `PlayBodyParsers.raw(memoryThreshold = ...,
  *      maxLength = ...)` plus `Content-Length` fast-fail — guaranteeing ZERO disk spill to `/tmp`,
  *      `request.body.asBytes().isDefined` for all valid `<= maxBytes` payloads, and deterministic
  *      RFC 9457 `413 Payload Too Large` without invoking `HttpErrorHandler.onClientError`.
  *   5. Validates `X-Webhook-Signature` syntax (`t={unix},v1={64-lower-hex}`, `t > 0`) and replay
  *      skew (`0..86400s`, allowing `0`) BEFORE secret inspection; executes constant-work dummy
  *      HMAC verification on missing/invalid secrets; evaluates all `(secret, v1)` pairs with
  *      `MessageDigest.isEqual` without early exit (primary + rotated `previousWebhookSecret`).
  *      All signature/secret/skew failures return an identical RFC 9457 `401 Unauthorized` envelope
  *      with ZERO secret-presence or timing oracle.
  *   6. Validates strict UTF-8 and RFC 8259 JSON (depth <= 32, duplicate-key rejection) and the
  *      Paymos webhook event envelope, returning RFC 9457 `400 Bad Request` on invalid payloads.
  *   7. Integrates with pluggable async [[PaymosReplayStore]] and automatically rolls back
  *      (`release(eventId)`) when the downstream controller throws, returns a failed `Future`, or
  *      responds with HTTP `5xx`.
  */
@Singleton
class PaymosWebhookAction(
    val config: PaymosConfig,
    bodyParsers: PlayBodyParsers,
    replayStore: PaymosReplayStore,
    clockSeconds: () => Long
)(using val executionContext: ExecutionContext, materializer: Materializer)
    extends ActionBuilder[PaymosWebhookRequest, RawBuffer]:

  @Inject
  def this(
      config: PaymosConfig,
      bodyParsers: PlayBodyParsers,
      replayStore: PaymosReplayStore
  )(implicit ec: ExecutionContext, mat: Materializer) =
    this(config, bodyParsers, replayStore, () => Instant.now().getEpochSecond)(using ec, mat)

  /** Returns a copy of this action builder using an explicit clock (useful for deterministic tests). */
  def withClock(customClockSeconds: () => Long): PaymosWebhookAction =
    new PaymosWebhookAction(config, bodyParsers, replayStore, customClockSeconds)

  /** Returns a copy of this action builder overriding the primary and optional previous webhook secrets
    * (for multi-tenant controllers). Unconfigured/invalid overrides still fail closed with uniform 401.
    */
  def withSecrets(
      primarySecret: Option[String],
      previousSecret: Option[String] = None
  ): PaymosWebhookAction =
    new PaymosWebhookAction(config, bodyParsers, replayStore, clockSeconds):
      override protected def resolveSecrets(
          request: Request[?]
      ): (Option[String], Option[String]) =
        (primarySecret, previousSecret)

  /** Scala 3 ergonomics helper equivalent to `apply(block)` without `BodyParser` overload ambiguity. */
  def handle(block: PaymosWebhookRequest[RawBuffer] => Result): play.api.mvc.Action[RawBuffer] =
    apply(block)

  /** Scala 3 ergonomics helper equivalent to `async(block)`. */
  def handleAsync(
      block: PaymosWebhookRequest[RawBuffer] => Future[Result]
  ): play.api.mvc.Action[RawBuffer] =
    async(block)

  /** Hook for subclasses or multi-tenant overrides to resolve `(primarySecret, previousSecret)`. */
  protected def resolveSecrets(request: Request[?]): (Option[String], Option[String]) =
    (config.webhookSecret, config.previousWebhookSecret)

  override def parser: BodyParser[RawBuffer] = BodyParser("paymos-webhook-raw") { requestHeader =>
    if !requestHeader.method.equalsIgnoreCase("POST") then
      Accumulator.done(Left(PaymosWebhookAction.MethodNotAllowedResult))
    else if PaymosWebhookAction.hasNonIdentityContentEncoding(requestHeader.headers) then
      Accumulator.done(Left(PaymosWebhookAction.UnsupportedMediaTypeResult))
    else
      PaymosWebhookAction.checkPreBodySignatureHeaders(requestHeader.headers) match
        case Left(problemResult) => Accumulator.done(Left(problemResult))
        case Right(_) =>
          val maxBytes = config.webhookMaxBodyBytes.toLong
          if PaymosWebhookAction.exceedsDeclaredContentLength(requestHeader.headers, maxBytes) then
            Accumulator.done(Left(PaymosWebhookAction.PayloadTooLargeResult))
          else
            // Keep memoryThreshold strictly above maxBytes so valid payloads <= maxBytes NEVER spill
            // to temporary files on disk and request.body.asBytes() is always Some(...).
            // Wrapping in bodyParsers.maxLength(maxBytes, ...) returns Right(Left(MaxSizeExceeded))
            // directly without invoking HttpErrorHandler.onClientError.
            val inMemoryRaw = bodyParsers.raw(
              memoryThreshold = maxBytes + 1L,
              maxLength = maxBytes + 1L
            )
            bodyParsers
              .maxLength(maxBytes, inMemoryRaw)(using materializer)(requestHeader)
              .map {
                case Right(Right(rawBuffer)) =>
                  if rawBuffer.size > maxBytes then Left(PaymosWebhookAction.PayloadTooLargeResult)
                  else Right(rawBuffer)
                case Right(Left(_)) =>
                  Left(PaymosWebhookAction.PayloadTooLargeResult)
                case Left(errResult) if errResult.header.status == 413 =>
                  Left(PaymosWebhookAction.PayloadTooLargeResult)
                case Left(_) =>
                  Left(PaymosWebhookAction.InvalidPayloadResult)
              }
  }

  override def invokeBlock[A](
      request: Request[A],
      block: PaymosWebhookRequest[A] => Future[Result]
  ): Future[Result] =
    // Defensive re-checks when invokeBlock is called directly outside the custom BodyParser.
    if !request.method.equalsIgnoreCase("POST") then
      return Future.successful(PaymosWebhookAction.MethodNotAllowedResult)
    if PaymosWebhookAction.hasNonIdentityContentEncoding(request.headers) then
      return Future.successful(PaymosWebhookAction.UnsupportedMediaTypeResult)

    val sigHeaderOpt = PaymosWebhookAction.checkPreBodySignatureHeaders(request.headers) match
      case Left(problemResult) => return Future.successful(problemResult)
      case Right(opt)          => opt

    val maxBytes = config.webhookMaxBodyBytes
    val rawBytes = extractRawBytes(request.body, maxBytes) match
      case Left(problemResult) => return Future.successful(problemResult)
      case Right(bytes)        => bytes

    val (primarySecret, previousSecret) = resolveSecrets(request)
    val matchedVerification = PaymosWebhookVerifier.verifyWithMatchedSecret(
      primarySecret = primarySecret,
      previousSecret = previousSecret,
      signatureHeader = sigHeaderOpt,
      rawBody = rawBytes,
      nowSeconds = clockSeconds(),
      toleranceSeconds = config.webhookToleranceSeconds,
      maxBodyBytes = maxBytes
    )
    val verification = matchedVerification.result

    if !verification.valid then
      val failureResult = verification.reason match
        case Some(PaymosWebhookVerifier.FailureReason.PayloadTooLarge) =>
          PaymosWebhookAction.PayloadTooLargeResult
        case _ =>
          PaymosWebhookAction.UnauthorizedResult
      return Future.successful(failureResult)

    val event = verification.event match
      case Some(ev) if !config.requireKnownEventType || PaymosCatalog.isWebhookEventType(ev.eventType) =>
        ev
      case _ =>
        return Future.successful(PaymosWebhookAction.InvalidPayloadResult)

    // Enforce webhook environment parity strictly AFTER signature & JSON envelope verification
    // and strictly BEFORE replayStore acquisition and downstream block execution.
    val apiKeyIsTest = config.apiKeyExpectedIsTest
    val primaryIsTest = primarySecret.flatMap(PaymosWebhookVerifier.inferWebhookSecretIsTest)
    val previousIsTest = previousSecret.flatMap(PaymosWebhookVerifier.inferWebhookSecretIsTest)
    val matchedSecretIsTest = matchedVerification.matchedSecretIsTest

    val hasEnvConflict =
      matchedVerification.environmentConflict ||
        PaymosWebhookAction.hasEnvironmentConflict(
          apiKeyIsTest,
          primaryIsTest,
          previousIsTest,
          matchedSecretIsTest
        )
    if hasEnvConflict then
      return Future.successful(PaymosWebhookAction.EnvironmentMismatchResult)

    apiKeyIsTest.orElse(matchedSecretIsTest) match
      case Some(expectedIsTest) =>
        event.data.get("is_test").map(PaymosJson.toPlayJsValue) match
          case Some(JsBoolean(actualIsTest)) if actualIsTest == expectedIsTest => ()
          case _ => return Future.successful(PaymosWebhookAction.EnvironmentMismatchResult)
      case None => ()

    replayStore.tryAcquire(event.eventId).flatMap { acquiredNew =>
      val isDuplicate = !acquiredNew
      val webhookRequest = new PaymosWebhookRequest(
        event = event,
        rawBodyBytes = rawBytes,
        verification = verification,
        isDuplicate = isDuplicate,
        request = request
      )

      val handlerFuture: Future[Result] =
        try block(webhookRequest)
        catch case NonFatal(ex) => Future.failed(ex)

      handlerFuture.transformWith {
        case Failure(ex) =>
          if acquiredNew then
            replayStore
              .release(event.eventId)
              .recover { case NonFatal(_) => () }
              .flatMap(_ => Future.failed(ex))
          else Future.failed(ex)
        case Success(res) if res.header.status >= 500 =>
          if acquiredNew then
            replayStore
              .release(event.eventId)
              .recover { case NonFatal(_) => () }
              .map(_ => res)
          else Future.successful(res)
        case Success(res) =>
          Future.successful(res)
      }
    }

  private def extractRawBytes[A](body: A, maxBytes: Int): Either[Result, Array[Byte]] = body match
    case rawBuffer: RawBuffer =>
      if rawBuffer.size > maxBytes.toLong then Left(PaymosWebhookAction.PayloadTooLargeResult)
      else
        rawBuffer.asBytes(maxBytes.toLong) match
          case Some(bs) =>
            if bs.length > maxBytes then Left(PaymosWebhookAction.PayloadTooLargeResult)
            else Right(bs.toArray)
          case None =>
            Left(PaymosWebhookAction.PayloadTooLargeResult)
    case bytes: Array[Byte] =>
      if bytes.length > maxBytes then Left(PaymosWebhookAction.PayloadTooLargeResult)
      else Right(bytes)
    case bs: org.apache.pekko.util.ByteString =>
      if bs.length > maxBytes then Left(PaymosWebhookAction.PayloadTooLargeResult)
      else Right(bs.toArray)
    case _ =>
      Left(PaymosWebhookAction.InvalidPayloadResult)

object PaymosWebhookAction:

  private[play] val MethodNotAllowedResult: Result =
    PaymosProblemDetails
      .localError(
        status = 405,
        code = "method_not_allowed",
        title = "Method Not Allowed",
        detail = "Webhook endpoint requires HTTP POST."
      )
      .toPlayResult(extraHeaders = Seq("Allow" -> "POST"))

  private[play] val UnsupportedMediaTypeResult: Result =
    PaymosProblemDetails
      .localError(
        status = 415,
        code = "unsupported_media_type",
        title = "Unsupported Media Type",
        detail = "Webhook payload must not use non-identity Content-Encoding."
      )
      .toPlayResult()

  private[play] val PayloadTooLargeResult: Result =
    PaymosProblemDetails
      .localError(
        status = 413,
        code = "payload_too_large",
        title = "Payload Too Large",
        detail = "Webhook payload exceeds maximum allowed size."
      )
      .toPlayResult()

  private[play] val ForbiddenSignatureHeaderResult: Result =
    PaymosProblemDetails
      .localError(
        status = 400,
        code = "invalid_signature_header",
        title = "Bad Request",
        detail = "Unsupported legacy signature header; send X-Webhook-Signature only."
      )
      .toPlayResult()

  private[play] val DuplicateSignatureHeaderResult: Result =
    PaymosProblemDetails
      .localError(
        status = 400,
        code = "duplicate_signature_header",
        title = "Bad Request",
        detail = "Duplicate X-Webhook-Signature headers are not allowed."
      )
      .toPlayResult()

  private[play] val InvalidHeaderResult: Result =
    PaymosProblemDetails
      .localError(
        status = 400,
        code = "invalid_header",
        title = "Bad Request",
        detail = "HTTP header syntax is invalid."
      )
      .toPlayResult()

  /** Uniform 401 RFC 9457 Problem Details returned on ALL signature/secret/skew failures
    * (zero secret-presence or timing oracle).
    */
  private[play] val UnauthorizedResult: Result =
    PaymosProblemDetails
      .localError(
        status = 401,
        code = "invalid_signature",
        title = "Unauthorized",
        detail = "Webhook signature verification failed."
      )
      .toPlayResult()

  private[play] val InvalidPayloadResult: Result =
    PaymosProblemDetails
      .localError(
        status = 400,
        code = "invalid_payload",
        title = "Bad Request",
        detail = "Webhook payload is malformed."
      )
      .toPlayResult()

  private[play] val EnvironmentMismatchResult: Result =
    PaymosProblemDetails.environmentMismatch().toPlayResult()

  private[play] def hasEnvironmentConflict(envs: Option[Boolean]*): Boolean =
    val defined = envs.flatten
    defined.exists(_ == true) && defined.exists(_ == false)

  /** Returns `true` iff any `Content-Encoding` header contains a non-empty token other than `identity`
    * (case-insensitive, comma-list-aware across all repeated header lines).
    */
  private[play] def hasNonIdentityContentEncoding(headers: Headers): Boolean =
    headers.getAll("Content-Encoding").exists { rawValue =>
      rawValue.split(",", -1).exists { token =>
        val normalized = token.trim.toLowerCase(Locale.ROOT)
        normalized.nonEmpty && normalized != "identity"
      }
    }

  /** Rejects legacy/aliased signature headers, duplicate `X-Webhook-Signature` headers,
    * and RFC 9110 header violations with RFC 9457 `400 Bad Request` before body buffering.
    */
  private[play] def checkPreBodySignatureHeaders(headers: Headers): Either[Result, Option[String]] =
    PaymosWebhookVerifier.inspectSignatureHeaders(headers.headers) match
      case Right(sigOpt) => Right(sigOpt)
      case Left((PaymosWebhookVerifier.FailureReason.ForbiddenHeaderAlias, _)) =>
        Left(ForbiddenSignatureHeaderResult)
      case Left((PaymosWebhookVerifier.FailureReason.DuplicateSignatureHeader, _)) =>
        Left(DuplicateSignatureHeaderResult)
      case Left(_) =>
        Left(InvalidHeaderResult)

  /** Fast-fails before body streaming if any `Content-Length` header declares > `maxBytes`. */
  private[play] def exceedsDeclaredContentLength(headers: Headers, maxBytes: Long): Boolean =
    headers.getAll("Content-Length").exists { rawCl =>
      val trimmed = rawCl.trim
      if trimmed.nonEmpty && trimmed.forall(c => c >= '0' && c <= '9') then
        val significant = trimmed.dropWhile(_ == '0')
        if significant.isEmpty then false
        else if significant.length > 18 then true
        else java.lang.Long.parseLong(significant) > maxBytes
      else false
    }
