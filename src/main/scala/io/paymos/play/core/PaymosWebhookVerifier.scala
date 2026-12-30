package io.paymos.play.core

import play.api.libs.json.JsObject
import java.nio.ByteBuffer
import java.nio.charset.{CharacterCodingException, CodingErrorAction, StandardCharsets}
import java.security.{GeneralSecurityException, MessageDigest}
import java.time.Instant
import java.util.{HexFormat, Locale}
import java.util.regex.Pattern
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import scala.collection.mutable

/** Fail-closed constant-time verifier and header generator for Paymos `X-Webhook-Signature`
  * headers (`t={unix},v1={64-lower-hex}[,v1=...]`, HMAC-SHA256 over `{t}.{raw_utf8_body}`).
  *
  * Zero secret-presence or timing oracle guarantees:
  *   1. Body size ceiling (`1 MiB` default), replay tolerance (`0..86400s`, explicitly allowing `0`),
  *      `X-Webhook-Signature` header syntax (`t > 0`, 64-char lowercase hex), and timestamp skew are
  *      ALL validated BEFORE inspecting whether any signing secret is configured or valid.
  *   2. If the signing secret is missing or invalid, a constant-work dummy HMAC-SHA256 and
  *      `MessageDigest.isEqual` comparison over every `v1` signature still executes before failing
  *      closed (`valid = false`, never accepting the dummy key).
  *   3. Every `(secret, v1)` pair is evaluated with `MessageDigest.isEqual` using bitwise `|` and
  *      `&` with ZERO early exit.
  */
object PaymosWebhookVerifier:

  /** Maximum accepted `v1=` signature entries per header. */
  val MaxV1Signatures: Int = 16

  /** Maximum accepted candidate signing secrets per verification call. */
  val MaxSecrets: Int = 16

  /** Maximum accepted `X-Webhook-Signature` header size in UTF-8 bytes. */
  val MaxHeaderBytes: Int = PaymosCatalog.MaxWebhookHeaderBytes

  /** Maximum accepted raw webhook payload size in bytes (1 MiB). */
  val MaxPayloadBytes: Int = PaymosCatalog.MaxWebhookPayloadBytes

  /** Maximum allowed JSON nesting depth for webhook event payloads. */
  val MaxJsonDepth: Int = PaymosJson.DefaultMaxDepth

  private val HmacAlgorithm: String = "HmacSHA256"
  private val LowerHex: HexFormat = HexFormat.of()
  private val CanonicalHeaderLower: String = PaymosCatalog.WebhookSignatureHeader.toLowerCase(Locale.ROOT)
  private val Rfc9110HeaderNamePattern: Pattern =
    Pattern.compile("\\A[A-Za-z0-9!#$%&'*+\\-.^_`|~]+\\z")
  private val HeaderValueForbiddenPattern: Pattern =
    Pattern.compile("[\\x00-\\x08\\x0a-\\x1f\\x7f-\\x9f]")

  private val DummyTimingKeyBytes: Array[Byte] =
    "whsec_dummy_constant_work_padding_key".getBytes(StandardCharsets.UTF_8)

  private val AliasVendor: String = "paymos"
  private val ForbiddenSignatureAliases: Set[String] = Set(
    s"x-$AliasVendor-signature",
    s"x-$AliasVendor-webhook",
    s"x-$AliasVendor-webhook-signature",
    s"$AliasVendor-signature",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256"
  )

  /** Specific fail-closed reason a webhook verification failed. */
  enum FailureReason:
    case PayloadTooLarge
    case InvalidPayload
    case InvalidTolerance
    case InvalidClock
    case InvalidHeaderName
    case InvalidHeaderValue
    case ForbiddenHeaderAlias
    case DuplicateSignatureHeader
    case MissingSignature
    case MalformedHeader
    case TimestampSkew
    case InvalidSecret
    case SignatureMismatch
    case InvalidEnvelope

  /** Parsed Paymos `X-Webhook-Signature` header. */
  final case class ParsedHeader(
      timestamp: Long,
      timestampStr: String,
      digests: Vector[Array[Byte]]
  )

  /** Parsed canonical Paymos webhook event envelope. */
  final case class PaymosWebhookEvent(
      eventId: String,
      eventType: String,
      version: Int,
      occurredAt: Long,
      data: Map[String, Any],
      rawJson: String
  ):
    /** Converts the event `data` object to an idiomatic Play `JsObject`. */
    def dataAsPlayJson: JsObject = PaymosJson.toPlayJsObject(data)

    /** Converts the full envelope to an idiomatic Play `JsObject`. */
    def toPlayJson: JsObject = PaymosJson.toPlayJsObject(
      Map(
        "event_id" -> eventId,
        "event_type" -> eventType,
        "version" -> version,
        "occurred_at" -> occurredAt,
        "data" -> data
      )
    )

  /** Structured outcome of verifying a Paymos `X-Webhook-Signature` header and raw body. */
  final case class VerificationResult(
      valid: Boolean,
      reason: Option[FailureReason],
      message: String,
      timestamp: Option[Long],
      matchedSecretIndex: Option[Int],
      matchedSignatureIndex: Option[Int],
      signatureCount: Int,
      skewSeconds: Option[Long],
      event: Option[PaymosWebhookEvent]
  )

  /** Verification outcome paired with the explicit environment (`is_test`) inferred from the exact
    * signing secret that matched (`whsec_live_*` -> `Some(false)`, `whsec_test_*` -> `Some(true)`,
    * generic unprefixed `whsec_*` or failed verification -> `None`) without exposing the raw secret.
    */
  final case class MatchedVerificationResult(
      result: VerificationResult,
      matchedSecretIsTest: Option[Boolean],
      environmentConflict: Boolean = false
  )

  private final case class NormalizedSecret(
      bytes: Array[Byte],
      isTest: Option[Boolean]
  )

  /** Infers the explicit webhook environment (`is_test`) from a Paymos signing secret prefix:
    * `whsec_live_*` -> `Some(false)`, `whsec_test_*` -> `Some(true)`, generic unprefixed `whsec_*`
    * (or invalid/null) -> `None`.
    */
  def inferWebhookSecretIsTest(secret: String): Option[Boolean] =
    if !PaymosRedactor.isValidWebhookSecret(secret) then None
    else if secret.startsWith("whsec_live_") then Some(false)
    else if secret.startsWith("whsec_test_") then Some(true)
    else None

  private def failResult(
      reason: FailureReason,
      message: String,
      timestamp: Option[Long] = None,
      signatureCount: Int = 0,
      skewSeconds: Option[Long] = None
  ): VerificationResult =
    VerificationResult(
      valid = false,
      reason = Some(reason),
      message = message,
      timestamp = timestamp,
      matchedSecretIndex = None,
      matchedSignatureIndex = None,
      signatureCount = signatureCount,
      skewSeconds = skewSeconds,
      event = None
    )

  /** Returns `true` iff `name` is a valid RFC 9110 HTTP header token name. */
  def isValidRfc9110HeaderName(name: String): Boolean =
    name != null && name.nonEmpty && Rfc9110HeaderNamePattern.matcher(name).matches()

  /** Returns `true` iff `signatureHeader` strictly conforms to `t={unix},v1={64-lower-hex}[,v1=...]`. */
  def isValidSignatureHeaderSyntax(signatureHeader: String): Boolean =
    parseHeader(signatureHeader).isDefined

  /** Strictly parses `X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]`. */
  def parseHeader(header: String): Option[ParsedHeader] =
    if header == null || header.isEmpty then return None
    if header.length > MaxHeaderBytes || header.getBytes(StandardCharsets.UTF_8).length > MaxHeaderBytes then
      return None
    if PaymosRedactor.containsControlChar(header) || !PaymosCheckoutUrlValidator.isPrintableAsciiOnly(header) then
      return None

    val parts = header.split(",", -1)
    var timestamp: Long = -1L
    var timestampStr: String = ""
    var timestampCount: Int = 0
    val digests = mutable.ArrayBuffer.empty[Array[Byte]]

    var i = 0
    while i < parts.length do
      val part = parts(i)
      if part.isEmpty then return None
      val eq = part.indexOf('=')
      if eq < 1 || eq == part.length - 1 then return None
      val key = part.substring(0, eq)
      val value = part.substring(eq + 1)
      if value.indexOf('=') >= 0 then return None

      if key == "t" then
        timestampCount += 1
        if timestampCount > 1 || !PaymosSigner.isCanonicalPositiveTimestamp(value) then return None
        timestamp = java.lang.Long.parseLong(value)
        timestampStr = value
      else if key == "v1" then
        if digests.length >= MaxV1Signatures || !isSixtyFourLowerHex(value) then return None
        digests += LowerHex.parseHex(value)
      else return None
      i += 1

    if timestamp <= 0L || timestampCount != 1 || digests.isEmpty then None
    else Some(ParsedHeader(timestamp, timestampStr, digests.toVector))

  /** Inspects raw HTTP headers for RFC 9110 validity, forbidden legacy signature aliases, and
    * duplicate `X-Webhook-Signature` headers.
    *
    * Returns `Right(Some(value))` when a single valid `X-Webhook-Signature` is present,
    * `Right(None)` when absent (and no alias/duplicate/invalid headers were sent), or
    * `Left((reason, message))` on structural header violations (`400`-class rejections).
    */
  def inspectSignatureHeaders(headers: Seq[(String, String)]): Either[(FailureReason, String), Option[String]] =
    val matched = mutable.ArrayBuffer.empty[String]
    val it = headers.iterator
    while it.hasNext do
      val (name, value) = it.next()
      if !isValidRfc9110HeaderName(name) then
        return Left(
          FailureReason.InvalidHeaderName -> "HTTP header name violates RFC 9110 token syntax."
        )
      if value == null || HeaderValueForbiddenPattern.matcher(value).find() ||
        PaymosRedactor.containsUnpairedSurrogate(value)
      then
        return Left(
          FailureReason.InvalidHeaderValue -> "HTTP header value contains disallowed control characters."
        )
      val lower = name.toLowerCase(Locale.ROOT)
      if ForbiddenSignatureAliases.contains(lower) then
        return Left(
          FailureReason.ForbiddenHeaderAlias ->
            s"Rejected non-canonical signature header alias; use ${PaymosCatalog.WebhookSignatureHeader} only."
        )
      if lower == CanonicalHeaderLower then matched += value

    if matched.length > 1 then
      Left(
        FailureReason.DuplicateSignatureHeader ->
          s"Duplicate ${PaymosCatalog.WebhookSignatureHeader} headers are not allowed."
      )
    else Right(matched.headOption)

  /** Strictly extracts the single `X-Webhook-Signature` header (rejecting aliases, duplicates, and missing). */
  def extractSignatureHeader(headers: Seq[(String, String)]): Either[(FailureReason, String), String] =
    inspectSignatureHeaders(headers).flatMap {
      case Some(v) => Right(v)
      case None =>
        Left(
          FailureReason.MissingSignature -> s"Missing ${PaymosCatalog.WebhookSignatureHeader} header."
        )
    }

  /** Verifies a webhook using optional primary and optional rotated previous secret, with zero
    * secret-presence or timing oracle.
    */
  def verify(
      primarySecret: Option[String],
      previousSecret: Option[String],
      signatureHeader: Option[String],
      rawBody: Array[Byte],
      nowSeconds: Long = Instant.now().getEpochSecond,
      toleranceSeconds: Long = PaymosCatalog.DefaultWebhookToleranceSeconds,
      maxBodyBytes: Int = MaxPayloadBytes
  ): VerificationResult =
    verifyWithMatchedSecret(
      primarySecret = primarySecret,
      previousSecret = previousSecret,
      signatureHeader = signatureHeader,
      rawBody = rawBody,
      nowSeconds = nowSeconds,
      toleranceSeconds = toleranceSeconds,
      maxBodyBytes = maxBodyBytes
    ).result

  /** Verifies a webhook using optional primary and optional rotated previous secret while also
    * reporting the explicit environment (`is_test`) inferred from the exact signing secret that
    * matched (handling secret deduplication without exposing raw secrets).
    */
  def verifyWithMatchedSecret(
      primarySecret: Option[String],
      previousSecret: Option[String],
      signatureHeader: Option[String],
      rawBody: Array[Byte],
      nowSeconds: Long = Instant.now().getEpochSecond,
      toleranceSeconds: Long = PaymosCatalog.DefaultWebhookToleranceSeconds,
      maxBodyBytes: Int = MaxPayloadBytes
  ): MatchedVerificationResult =
    // Step 1: Validate body ceiling BEFORE secret check (zero 413-vs-401 oracle).
    if maxBodyBytes < 1 then
      return MatchedVerificationResult(
        failResult(FailureReason.InvalidPayload, "maxBodyBytes must be a positive integer."),
        None
      )
    if rawBody == null then
      return MatchedVerificationResult(
        failResult(FailureReason.InvalidPayload, "Webhook raw payload bytes must not be null."),
        None
      )
    if rawBody.length > maxBodyBytes then
      return MatchedVerificationResult(
        failResult(
          FailureReason.PayloadTooLarge,
          s"Webhook payload exceeds maximum allowed size ($maxBodyBytes bytes)."
        ),
        None
      )

    // Step 2: Validate tolerance (0..86400s allowing 0) and clock BEFORE secret check.
    if toleranceSeconds < PaymosCatalog.MinWebhookToleranceSeconds ||
      toleranceSeconds > PaymosCatalog.MaxWebhookToleranceSeconds
    then
      return MatchedVerificationResult(
        failResult(
          FailureReason.InvalidTolerance,
          s"Webhook tolerance must be between ${PaymosCatalog.MinWebhookToleranceSeconds} and " +
            s"${PaymosCatalog.MaxWebhookToleranceSeconds} seconds."
        ),
        None
      )
    if nowSeconds <= 0L || nowSeconds > PaymosCatalog.MaxUnixTimestamp then
      return MatchedVerificationResult(
        failResult(
          FailureReason.InvalidClock,
          "Reference Unix timestamp must be a positive 1..12-digit integer."
        ),
        None
      )

    // Step 3: Validate X-Webhook-Signature presence & syntax BEFORE secret check.
    val rawHeader = signatureHeader.filter(_.nonEmpty) match
      case Some(h) => h
      case None =>
        return MatchedVerificationResult(
          failResult(
            FailureReason.MissingSignature,
            s"Missing ${PaymosCatalog.WebhookSignatureHeader} header."
          ),
          None
        )

    val parsed = parseHeader(rawHeader) match
      case Some(p) => p
      case None =>
        return MatchedVerificationResult(
          failResult(
            FailureReason.MalformedHeader,
            s"Malformed ${PaymosCatalog.WebhookSignatureHeader} header."
          ),
          None
        )

    // Step 4: Validate replay skew BEFORE secret check (overflow-safe BigInt arithmetic).
    val skewBig = (BigInt(nowSeconds) - BigInt(parsed.timestamp)).abs
    val skewOpt = if skewBig.isValidLong then Some(skewBig.toLong) else Some(Long.MaxValue)
    if skewBig > BigInt(toleranceSeconds) then
      return MatchedVerificationResult(
        failResult(
          FailureReason.TimestampSkew,
          "Webhook timestamp is outside the allowed replay tolerance window.",
          timestamp = Some(parsed.timestamp),
          signatureCount = parsed.digests.length,
          skewSeconds = skewOpt
        ),
        None
      )

    // Step 5: Normalize secrets AFTER body/header/skew validation; run constant-work dummy HMAC if invalid.
    val secretEntries = normalizeSecrets(primarySecret, previousSecret)
    if secretEntries.isEmpty then
      val dummyDigest = computeHmac(DummyTimingKeyBytes, parsed.timestampStr, rawBody)
      var dIdx = 0
      while dIdx < parsed.digests.length do
        val _ = MessageDigest.isEqual(parsed.digests(dIdx), dummyDigest)
        dIdx += 1
      return MatchedVerificationResult(
        failResult(
          FailureReason.InvalidSecret,
          "Webhook signature verification failed.",
          timestamp = Some(parsed.timestamp),
          signatureCount = parsed.digests.length,
          skewSeconds = skewOpt
        ),
        None
      )

    // Step 6: Evaluate EVERY (secret, v1) pair with constant-time MessageDigest.isEqual.
    // ZERO early exit and bitwise | / & so no short-circuiting ever occurs.
    var anyMatched = false
    var matchedSecretIndex = -1
    var matchedSignatureIndex = -1
    var matchedLiveSecret = false
    var matchedTestSecret = false
    var sIdx = 0
    while sIdx < secretEntries.length do
      val entry = secretEntries(sIdx)
      val expected = computeHmac(entry.bytes, parsed.timestampStr, rawBody)
      val isLiveEntry = entry.isTest.contains(false)
      val isTestEntry = entry.isTest.contains(true)
      var vIdx = 0
      while vIdx < parsed.digests.length do
        val equal = MessageDigest.isEqual(parsed.digests(vIdx), expected)
        val firstMatch = equal & (matchedSecretIndex < 0)
        anyMatched |= equal
        matchedLiveSecret |= (equal & isLiveEntry)
        matchedTestSecret |= (equal & isTestEntry)
        if firstMatch then
          matchedSecretIndex = sIdx
          matchedSignatureIndex = vIdx
        vIdx += 1
      sIdx += 1

    if !anyMatched then
      return MatchedVerificationResult(
        failResult(
          FailureReason.SignatureMismatch,
          "Webhook signature verification failed.",
          timestamp = Some(parsed.timestamp),
          signatureCount = parsed.digests.length,
          skewSeconds = skewOpt
        ),
        None
      )

    val envConflict = matchedLiveSecret & matchedTestSecret
    val matchedEnv =
      if envConflict then None
      else if matchedLiveSecret then Some(false)
      else if matchedTestSecret then Some(true)
      else None

    val eventOpt = tryParseEnvelope(rawBody, requireKnownEventType = false)
    val result = VerificationResult(
      valid = true,
      reason = None,
      message =
        s"Signature valid (t=${parsed.timestamp}, matched secret #${matchedSecretIndex + 1}, v1 #${matchedSignatureIndex + 1}).",
      timestamp = Some(parsed.timestamp),
      matchedSecretIndex = Some(matchedSecretIndex),
      matchedSignatureIndex = Some(matchedSignatureIndex),
      signatureCount = parsed.digests.length,
      skewSeconds = skewOpt,
      event = eventOpt
    )
    MatchedVerificationResult(result, matchedEnv, envConflict)

  /** Verifies a webhook from a UTF-8 string body, pre-checking size and lone surrogates before allocation. */
  def verifyString(
      primarySecret: Option[String],
      previousSecret: Option[String],
      signatureHeader: Option[String],
      rawBody: String,
      nowSeconds: Long = Instant.now().getEpochSecond,
      toleranceSeconds: Long = PaymosCatalog.DefaultWebhookToleranceSeconds,
      maxBodyBytes: Int = MaxPayloadBytes
  ): VerificationResult =
    if maxBodyBytes < 1 then
      failResult(FailureReason.InvalidPayload, "maxBodyBytes must be a positive integer.")
    else if rawBody == null then
      failResult(FailureReason.InvalidPayload, "Webhook raw payload must not be null.")
    else if rawBody.length > maxBodyBytes then
      failResult(
        FailureReason.PayloadTooLarge,
        s"Webhook payload exceeds maximum allowed size ($maxBodyBytes bytes)."
      )
    else if PaymosRedactor.containsUnpairedSurrogate(rawBody) then
      failResult(
        FailureReason.InvalidPayload,
        "Webhook raw payload must not contain unpaired UTF-16 surrogates."
      )
    else
      verify(
        primarySecret,
        previousSecret,
        signatureHeader,
        rawBody.getBytes(StandardCharsets.UTF_8),
        nowSeconds,
        toleranceSeconds,
        maxBodyBytes
      )

  /** Verifies signature AND requires a valid strict UTF-8 / RFC 8259 Paymos event envelope. */
  def verifyAndParseEnvelope(
      primarySecret: Option[String],
      previousSecret: Option[String],
      signatureHeader: Option[String],
      rawBody: Array[Byte],
      nowSeconds: Long = Instant.now().getEpochSecond,
      toleranceSeconds: Long = PaymosCatalog.DefaultWebhookToleranceSeconds,
      requireKnownEventType: Boolean = false,
      maxBodyBytes: Int = MaxPayloadBytes
  ): VerificationResult =
    val res = verify(
      primarySecret,
      previousSecret,
      signatureHeader,
      rawBody,
      nowSeconds,
      toleranceSeconds,
      maxBodyBytes
    )
    if !res.valid then res
    else
      res.event match
        case Some(ev) if !requireKnownEventType || PaymosCatalog.isWebhookEventType(ev.eventType) =>
          res
        case _ =>
          failResult(
            FailureReason.InvalidEnvelope,
            "Signature matched, but payload is not a valid Paymos webhook event JSON envelope.",
            timestamp = res.timestamp,
            signatureCount = res.signatureCount,
            skewSeconds = res.skewSeconds
          )

  /** Generates a canonical `X-Webhook-Signature` header (`t={ts},v1={64-lower-hex}`). */
  def generateHeader(secret: String, rawBody: Array[Byte], timestampSeconds: Long): String =
    PaymosRedactor.validateWebhookSecret(secret)
    val tsStr = PaymosSigner.validateTimestamp(timestampSeconds)
    if rawBody == null then
      throw new IllegalArgumentException("Webhook raw payload must not be null.")
    if rawBody.length > MaxPayloadBytes then
      throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size (1 MiB).")
    val digest = computeHmac(secret.getBytes(StandardCharsets.UTF_8), tsStr, rawBody)
    s"t=$tsStr,v1=${LowerHex.formatHex(digest)}"

  /** Generates a rotated dual-`v1` `X-Webhook-Signature` header (`t={ts},v1={primary},v1={previous}`). */
  def generateRotatedHeader(
      primarySecret: String,
      previousSecret: String,
      rawBody: Array[Byte],
      timestampSeconds: Long
  ): String =
    PaymosRedactor.validateWebhookSecret(primarySecret)
    PaymosRedactor.validateWebhookSecret(previousSecret)
    val tsStr = PaymosSigner.validateTimestamp(timestampSeconds)
    if rawBody == null then
      throw new IllegalArgumentException("Webhook raw payload must not be null.")
    if rawBody.length > MaxPayloadBytes then
      throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size (1 MiB).")
    val first = LowerHex.formatHex(computeHmac(primarySecret.getBytes(StandardCharsets.UTF_8), tsStr, rawBody))
    val second = LowerHex.formatHex(computeHmac(previousSecret.getBytes(StandardCharsets.UTF_8), tsStr, rawBody))
    s"t=$tsStr,v1=$first,v1=$second"

  /** Parses and validates a raw UTF-8 webhook payload strictly without signature checking. */
  def tryParseEnvelope(rawBody: Array[Byte], requireKnownEventType: Boolean): Option[PaymosWebhookEvent] =
    if rawBody == null then return None
    val text =
      try
        StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(rawBody))
          .toString
      catch case _: CharacterCodingException => return None

    val jsonText = if text.startsWith("\ufeff") then text.substring(1) else text
    val root =
      try PaymosJson.parseObject(jsonText, maxDepth = MaxJsonDepth, rejectLoneSurrogates = true)
      catch case _: PaymosJson.JsonException => return None

    for
      eventId <- PaymosJson.getString(root, "event_id")
      if !PaymosRedactor.containsWhitespaceOrControl(eventId) && eventId.nonEmpty && eventId.length <= 256
      safeEventId <-
        try Some(PaymosCheckoutUrlValidator.validateSafeIdentifier(eventId, "event_id")).filter(_ == eventId)
        catch case _: IllegalArgumentException => None
      eventType <- PaymosJson.getString(root, "event_type")
      if eventType.trim.nonEmpty && eventType.length <= 128 && !PaymosRedactor.containsControlChar(eventType)
      if !requireKnownEventType || PaymosCatalog.isWebhookEventType(eventType)
      version <- PaymosJson.getLong(root, "version")
      if version >= 1L && version <= Int.MaxValue.toLong
      occurredAt <- PaymosJson.getLong(root, "occurred_at")
      if occurredAt > 0L && occurredAt <= PaymosCatalog.MaxUnixTimestamp
      data <- PaymosJson.getObject(root, "data")
    yield PaymosWebhookEvent(
      eventId = safeEventId,
      eventType = eventType,
      version = version.toInt,
      occurredAt = occurredAt,
      data = data,
      rawJson = jsonText
    )

  private def normalizeSecrets(
      primarySecret: Option[String],
      previousSecret: Option[String]
  ): Vector[NormalizedSecret] =
    primarySecret match
      case None => Vector.empty
      case Some(primary) if !PaymosRedactor.isValidWebhookSecret(primary) => Vector.empty
      case Some(primary) =>
        val pEntry = NormalizedSecret(
          primary.getBytes(StandardCharsets.UTF_8),
          inferWebhookSecretIsTest(primary)
        )
        previousSecret match
          case None => Vector(pEntry)
          case Some(prev) if !PaymosRedactor.isValidWebhookSecret(prev) =>
            // Fail closed uniformly if rotated previousSecret is empty or has an invalid format.
            Vector.empty
          case Some(prev) =>
            val prevBytes = prev.getBytes(StandardCharsets.UTF_8)
            if java.util.Arrays.equals(pEntry.bytes, prevBytes) then Vector(pEntry)
            else Vector(pEntry, NormalizedSecret(prevBytes, inferWebhookSecretIsTest(prev)))

  private def computeHmac(secretBytes: Array[Byte], timestampStr: String, rawBody: Array[Byte]): Array[Byte] =
    try
      val mac = Mac.getInstance(HmacAlgorithm)
      mac.init(new SecretKeySpec(secretBytes, HmacAlgorithm))
      mac.update((timestampStr + ".").getBytes(StandardCharsets.US_ASCII))
      mac.update(rawBody)
      mac.doFinal()
    catch
      case ex: GeneralSecurityException =>
        throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex)

  private def isSixtyFourLowerHex(value: String): Boolean =
    if value == null || value.length != 64 then false
    else
      var i = 0
      while i < 64 do
        val c = value.charAt(i)
        val ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
        if !ok then return false
        i += 1
      true
