package io.paymos.play.core

import java.nio.charset.StandardCharsets
import java.security.{GeneralSecurityException, MessageDigest, NoSuchAlgorithmException}
import java.util.{Base64, HexFormat, Locale}
import java.util.regex.Pattern
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import scala.collection.immutable.ListMap
import scala.collection.mutable

/** Canonical Paymos Merchant API v1 HMAC-SHA256 request signer, RFC 3986 encode-before-sort query
  * canonicalizer, and 6-pass percent-decoded route/role/environment policy validator.
  *
  * Exact wire contract (`https://api.paymos.io`):
  *   - `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}`
  *   - `X-Request-Timestamp: {unix_seconds}`
  *   - Canonical 5-line string: `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}`
  *   - `body_hash`: lowercase hex SHA-256 of exact UTF-8 body bytes, or `""` when empty (never `sha256("")`).
  *   - `/v1/time*` is unsigned and must never be signed with an API key.
  *   - `/v1/balances*`, `/v1/withdrawals*`, `/v1/sandbox/balances*`, and `/v1/sandbox/withdrawals*`
  *     require Payout keys (`rk_*`); `/v1/sandbox/...` requires Sandbox (`*_test_*`) credentials.
  *   - `/v1/invoices*`, `/v1/payment-channels*`, `/v1/payment-channel-deposits*`, `/v1/refunds*`,
  *     and their `/v1/sandbox/...` counterparts require Payment keys (`pk_*`).
  *   - Unrecognized `/v1/sandbox/...` routes fail closed.
  */
object PaymosSigner:

  /** Maximum accepted HTTP method token length. */
  val MaxHttpMethodLength: Int = 32

  private val HmacAlgorithm: String = "HmacSHA256"
  private val LowerHex: HexFormat = HexFormat.of()
  private val AsciiMethodPattern: Pattern = Pattern.compile("\\A[A-Za-z]+\\z")
  private val EncodedControlPattern: Pattern =
    Pattern.compile("(?i)%(?:0[0-9a-f]|1[0-9a-f]|7f)")

  /** Immutable signed request bundle with a redacted `toString()`. */
  final case class SignedRequest(
      timestamp: String,
      bodyHash: String,
      stringToSign: String,
      signature: String,
      authorization: String,
      headers: Map[String, String]
  ):
    override def toString: String =
      s"SignedRequest(timestamp=$timestamp, bodyHash=$bodyHash, " +
        s"signature=${PaymosRedactor.Redacted}, " +
        s"authorization=${PaymosCatalog.AuthorizationSchemePrefix}${PaymosRedactor.Redacted})"

  private final case class EncodedPair(key: String, value: String) extends Ordered[EncodedPair]:
    override def compare(that: EncodedPair): Int =
      val c = this.key.compareTo(that.key)
      if c != 0 then c else this.value.compareTo(that.value)

  /** Validates a strict positive `1..12`-digit canonical Unix timestamp string. */
  def validateTimestamp(timestamp: String): String =
    if !isCanonicalPositiveTimestamp(timestamp) then
      throw new IllegalArgumentException(
        "Request timestamp must be a positive 1..12-digit Unix timestamp without leading zeros."
      )
    timestamp

  /** Validates a strict positive `1..12`-digit Unix timestamp integer. */
  def validateTimestamp(timestampSeconds: Long): String =
    if timestampSeconds <= 0L || timestampSeconds > PaymosCatalog.MaxUnixTimestamp then
      throw new IllegalArgumentException(
        s"Request timestamp must be between 1 and ${PaymosCatalog.MaxUnixTimestamp}."
      )
    java.lang.Long.toString(timestampSeconds)

  /** Returns `true` iff `value` is a canonical positive `1..12`-digit Unix timestamp string. */
  def isCanonicalPositiveTimestamp(value: String): Boolean =
    if value == null || value.isEmpty || value.length > 12 || value.charAt(0) == '0' then false
    else
      var i = 0
      while i < value.length do
        val c = value.charAt(i)
        if c < '0' || c > '9' then return false
        i += 1
      try
        val parsed = java.lang.Long.parseLong(value)
        parsed > 0L && parsed <= PaymosCatalog.MaxUnixTimestamp
      catch case _: NumberFormatException => false

  /** Computes the canonical Paymos body hash: lowercase hex SHA-256 of exact bytes, or `""`
    * when there is no body (never `sha256("")`).
    */
  def bodyHash(body: Array[Byte]): String =
    if body == null || body.isEmpty then ""
    else
      try
        val digest = MessageDigest.getInstance("SHA-256").digest(body)
        LowerHex.formatHex(digest)
      catch
        case ex: NoSuchAlgorithmException =>
          throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex)

  /** Computes the canonical Paymos body hash from a UTF-8 string (empty string -> `""`). */
  def bodyHash(body: String): String =
    if body == null || body.isEmpty then ""
    else
      if PaymosRedactor.containsUnpairedSurrogate(body) then
        throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.")
      bodyHash(body.getBytes(StandardCharsets.UTF_8))

  /** Builds a deterministic RFC 3986 query string using strict encode-before-sort ordering,
    * including a leading `?` when non-empty.
    */
  def buildQuery(params: Seq[(String, String)]): String =
    if params == null || params.isEmpty then ""
    else
      val pairs = mutable.ArrayBuffer.empty[EncodedPair]
      for (key, value) <- params do
        if key == null ||
          key.trim.isEmpty ||
          PaymosRedactor.containsControlChar(key) ||
          PaymosRedactor.containsUnpairedSurrogate(key)
        then
          throw new IllegalArgumentException(
            "Query parameter keys must be non-blank without control characters or unpaired surrogates."
          )
        rejectEmbeddedCredentialPrefix(key, "Query parameter key")
        if value != null && value.nonEmpty then
          if PaymosRedactor.containsControlChar(value) || PaymosRedactor.containsUnpairedSurrogate(value) then
            throw new IllegalArgumentException(
              "Query parameter values must not contain control characters or unpaired surrogates."
            )
          rejectEmbeddedCredentialPrefix(value, "Query parameter value")
          pairs += EncodedPair(
            PaymosCheckoutUrlValidator.rfc3986Encode(key),
            PaymosCheckoutUrlValidator.rfc3986Encode(value)
          )
      if pairs.isEmpty then ""
      else
        val sorted = pairs.sorted
        sorted.iterator.map(p => s"${p.key}=${p.value}").mkString("?", "&", "")

  /** Validates and canonicalizes a raw query string using RFC 3986 encode-before-sort ordering. */
  def canonicalizeQuery(rawQuery: String): String =
    if rawQuery == null || rawQuery.isEmpty then ""
    else if rawQuery == "?" then
      throw new IllegalArgumentException("Query string must not be a bare '?'.")
    else
      if !PaymosCheckoutUrlValidator.isPrintableAsciiOnly(rawQuery) ||
        PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(rawQuery) ||
        rawQuery.indexOf('\\') >= 0 ||
        rawQuery.indexOf('#') >= 0
      then
        throw new IllegalArgumentException(
          "Query string must contain printable ASCII without whitespace, controls, '\\', disallowed delimiters, or '#'."
        )
      val trimmed = if rawQuery.startsWith("?") then rawQuery.substring(1) else rawQuery
      if trimmed.isEmpty then
        throw new IllegalArgumentException("Query string must not be a bare '?'.")
      if trimmed.indexOf('?') >= 0 then
        throw new IllegalArgumentException("Query string must not contain multiple '?' characters.")
      val pairs = parseAndValidateQueryPairs(trimmed).sorted
      pairs.iterator.map(p => s"${p.key}=${p.value}").mkString("?", "&", "")

  /** Returns `true` iff `path` (raw or up to 6-pass percent-decoded lowercase) targets unsigned `/v1/time*`. */
  def isUnsignedRoute(path: String): Boolean =
    val cleanPath = PaymosCheckoutUrlValidator.validateApiPath(path)
    val mp = PaymosCheckoutUrlValidator.inspectMultiPassPercentStrict(cleanPath)
    if mp.exceededMaxPasses then
      throw new IllegalArgumentException("API request path contains deeply nested percent-encoding.")
    mp.passes.exists { candidate =>
      if candidate.indexOf(';') >= 0 then
        throw new IllegalArgumentException("API request path must not contain matrix parameters (';').")
      matchesRoutePrefix(normalizeRouteCandidate(candidate), "/v1/time")
    }

  /** Enforces Paymos route-vs-role and environment policy across raw and up to 6-pass
    * percent-decoded lowercase paths.
    */
  def validateKeyForRoute(keyMeta: PaymosRedactor.KeyMetadata, path: String): Unit =
    val cleanPath = PaymosCheckoutUrlValidator.validateApiPath(path)
    val mp = PaymosCheckoutUrlValidator.inspectMultiPassPercentStrict(cleanPath)
    if mp.exceededMaxPasses then
      throw new IllegalArgumentException("API request path contains deeply nested percent-encoding.")
    for candidate <- mp.passes do validateSingleRoutePass(keyMeta, candidate)

  /** Builds the exact canonical 5-line string signed by Paymos Merchant API requests. */
  def stringToSign(
      timestamp: String,
      method: String,
      path: String,
      query: String,
      body: Array[Byte]
  ): String =
    val validTs = validateTimestamp(timestamp)
    if method == null ||
      method.length > MaxHttpMethodLength ||
      !AsciiMethodPattern.matcher(method).matches()
    then
      throw new IllegalArgumentException(
        s"HTTP method must be a non-empty ASCII alphabetic token (at most $MaxHttpMethodLength characters)."
      )
    val validPath = PaymosCheckoutUrlValidator.validateApiPath(path)
    val safeQuery =
      if query == null || query.isEmpty then ""
      else
        validateFormattedQuery(query)
        query
    s"$validTs\n${method.toUpperCase(Locale.ROOT)}\n$validPath\n$safeQuery\n${bodyHash(body)}"

  /** Builds the exact canonical 5-line string from a UTF-8 body string. */
  def stringToSign(
      timestamp: String,
      method: String,
      path: String,
      query: String,
      body: String
  ): String =
    if body != null && PaymosRedactor.containsUnpairedSurrogate(body) then
      throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.")
    val bytes =
      if body == null || body.isEmpty then Array.emptyByteArray
      else body.getBytes(StandardCharsets.UTF_8)
    stringToSign(timestamp, method, path, query, bytes)

  /** Computes a Base64-encoded HMAC-SHA256 signature over the canonical string. */
  def sign(apiSecret: String, canonicalString: String): String =
    PaymosRedactor.validateApiSecret(apiSecret)
    if canonicalString == null then
      throw new IllegalArgumentException("Canonical string is required.")
    if PaymosRedactor.containsUnpairedSurrogate(canonicalString) then
      throw new IllegalArgumentException("Canonical string must not contain unpaired UTF-16 surrogates.")
    try
      val mac = Mac.getInstance(HmacAlgorithm)
      mac.init(new SecretKeySpec(apiSecret.getBytes(StandardCharsets.UTF_8), HmacAlgorithm))
      val sig = mac.doFinal(canonicalString.getBytes(StandardCharsets.UTF_8))
      Base64.getEncoder.encodeToString(sig)
    catch
      case ex: GeneralSecurityException =>
        throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex)

  /** Signs a Paymos Merchant API v1 request with full route/role/environment and secret-leak checks. */
  def signRequest(
      apiKey: String,
      apiSecret: String,
      method: String,
      path: String,
      queryParams: Seq[(String, String)] = Seq.empty,
      body: Array[Byte] = Array.emptyByteArray,
      timestampSeconds: Long
  ): SignedRequest =
    val keyMeta = PaymosRedactor.validateCredentialPair(apiKey, apiSecret)
    val ts = validateTimestamp(timestampSeconds)
    val cleanPath = PaymosCheckoutUrlValidator.validateApiPath(path)
    validateKeyForRoute(keyMeta, cleanPath)
    rejectActiveSecretInParams(queryParams, apiSecret)
    val query = buildQuery(queryParams)
    rejectActiveSecretInComponent(cleanPath, apiSecret, "Request path")
    rejectActiveSecretInComponent(query, apiSecret, "Query string")
    buildSignedRequest(apiKey, apiSecret, ts, method, cleanPath, query, body)

  /** Signs a Paymos Merchant API v1 request using a raw or pre-formatted query string and UTF-8 body. */
  def signRequestRawQuery(
      apiKey: String,
      apiSecret: String,
      method: String,
      path: String,
      rawQuery: String = "",
      body: String = "",
      timestampSeconds: Long
  ): SignedRequest =
    if body != null && PaymosRedactor.containsUnpairedSurrogate(body) then
      throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.")
    val keyMeta = PaymosRedactor.validateCredentialPair(apiKey, apiSecret)
    val ts = validateTimestamp(timestampSeconds)
    val cleanPath = PaymosCheckoutUrlValidator.validateApiPath(path)
    validateKeyForRoute(keyMeta, cleanPath)
    val query = canonicalizeQuery(rawQuery)
    rejectActiveSecretInComponent(cleanPath, apiSecret, "Request path")
    rejectActiveSecretInComponent(query, apiSecret, "Query string")
    val bodyBytes =
      if body == null || body.isEmpty then Array.emptyByteArray
      else body.getBytes(StandardCharsets.UTF_8)
    buildSignedRequest(apiKey, apiSecret, ts, method, cleanPath, query, bodyBytes)

  private def buildSignedRequest(
      apiKey: String,
      apiSecret: String,
      ts: String,
      method: String,
      cleanPath: String,
      query: String,
      body: Array[Byte]
  ): SignedRequest =
    val hash = bodyHash(body)
    val canonical = stringToSign(ts, method, cleanPath, query, body)
    val sig = sign(apiSecret, canonical)
    val auth = s"${PaymosCatalog.AuthorizationSchemePrefix}$apiKey:$sig"
    val headers = ListMap(
      PaymosCatalog.AuthorizationHeader -> auth,
      PaymosCatalog.RequestTimestampHeader -> ts
    )
    SignedRequest(ts, hash, canonical, sig, auth, headers)

  private def normalizeRouteCandidate(path: String): String =
    val lowered = path.toLowerCase(Locale.ROOT)
    if lowered.length > 1 && lowered.endsWith("/") then lowered.dropRight(1) else lowered

  private def matchesRoutePrefix(normalizedLowerPath: String, prefix: String): Boolean =
    normalizedLowerPath == prefix || normalizedLowerPath.startsWith(s"$prefix/")

  private def validateSingleRoutePass(
      keyMeta: PaymosRedactor.KeyMetadata,
      candidatePath: String
  ): Unit =
    if candidatePath.indexOf(';') >= 0 then
      throw new IllegalArgumentException("API request path must not contain matrix parameters (';').")
    val normalized = normalizeRouteCandidate(candidatePath)

    if matchesRoutePrefix(normalized, "/v1/time") then
      throw new IllegalArgumentException(
        "GET /v1/time is an unsigned anonymous endpoint and must not be signed with an API key."
      )

    if matchesRoutePrefix(normalized, "/v1/sandbox") then
      if keyMeta.environment != PaymosRedactor.KeyEnvironment.Sandbox then
        throw new IllegalArgumentException(
          "Sandbox routes (/v1/sandbox/...) require a Sandbox (*_test_*) API key and secret."
        )
      if matchesRoutePrefix(normalized, "/v1/sandbox/withdrawals") ||
        matchesRoutePrefix(normalized, "/v1/sandbox/balances")
      then
        if keyMeta.role != PaymosRedactor.KeyRole.Payout then
          throw new IllegalArgumentException(
            "Sandbox withdrawal and balance routes require a Payout key (rk_test_*)."
          )
      else if matchesRoutePrefix(normalized, "/v1/sandbox/invoices") ||
        matchesRoutePrefix(normalized, "/v1/sandbox/payment-channels") ||
        matchesRoutePrefix(normalized, "/v1/sandbox/payment-channel-deposits") ||
        matchesRoutePrefix(normalized, "/v1/sandbox/refunds")
      then
        if keyMeta.role != PaymosRedactor.KeyRole.Payment then
          throw new IllegalArgumentException(
            "Sandbox invoice, payment channel, and refund routes require a Payment key (pk_test_*)."
          )
      else
        throw new IllegalArgumentException(
          "Unrecognized /v1/sandbox/* route rejected (fail-closed policy)."
        )
      return

    if matchesRoutePrefix(normalized, "/v1/balances") ||
      matchesRoutePrefix(normalized, "/v1/withdrawals")
    then
      if keyMeta.role != PaymosRedactor.KeyRole.Payout then
        throw new IllegalArgumentException(
          "Balance and withdrawal routes require a Payout key (rk_live_* or rk_test_*)."
        )
      return

    if matchesRoutePrefix(normalized, "/v1/invoices") ||
      matchesRoutePrefix(normalized, "/v1/payment-channels") ||
      matchesRoutePrefix(normalized, "/v1/payment-channel-deposits") ||
      matchesRoutePrefix(normalized, "/v1/refunds")
    then
      if keyMeta.role != PaymosRedactor.KeyRole.Payment then
        throw new IllegalArgumentException(
          "Invoice, payment channel, and refund routes require a Payment key (pk_live_* or pk_test_*)."
        )

  private def validateFormattedQuery(query: String): Unit =
    if !query.startsWith("?") ||
      query == "?" ||
      !PaymosCheckoutUrlValidator.isPrintableAsciiOnly(query) ||
      PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(query) ||
      query.indexOf('\\') >= 0 ||
      query.indexOf('#') >= 0 ||
      query.indexOf('?', 1) >= 0
    then
      throw new IllegalArgumentException(
        "Non-empty query string must start with '?', contain valid key=value pairs, and omit '#', '\\', disallowed delimiters, or duplicate '?'."
      )
    parseAndValidateQueryPairs(query.substring(1))
    ()

  private def parseAndValidateQueryPairs(rawWithoutQuestionMark: String): Vector[EncodedPair] =
    val out = mutable.ArrayBuffer.empty[EncodedPair]
    for part <- rawWithoutQuestionMark.split("&", -1) do
      val eq = part.indexOf('=')
      if eq < 1 || eq == part.length - 1 then
        throw new IllegalArgumentException("Each query parameter must be formatted as key=value.")
      val rawKey = part.substring(0, eq)
      val rawVal = part.substring(eq + 1)
      if rawVal.indexOf('=') >= 0 then
        throw new IllegalArgumentException("Query parameter values must percent-encode '=' as '%3D'.")
      if PaymosCheckoutUrlValidator.hasMalformedPercentEscape(rawKey) ||
        PaymosCheckoutUrlValidator.hasMalformedPercentEscape(rawVal) ||
        EncodedControlPattern.matcher(rawKey).find() ||
        EncodedControlPattern.matcher(rawVal).find()
      then
        throw new IllegalArgumentException(
          "Query string contains malformed or disallowed percent-encoding."
        )
      val decKey = PaymosCheckoutUrlValidator.decodePercentStrictUtf8(rawKey)
      val decVal = PaymosCheckoutUrlValidator.decodePercentStrictUtf8(rawVal)
      if decKey.isEmpty || decVal.isEmpty ||
        PaymosRedactor.containsControlChar(decKey) ||
        PaymosRedactor.containsControlChar(decVal)
      then
        throw new IllegalArgumentException("Query parameters must be non-empty without control characters.")
      rejectEmbeddedCredentialPrefix(rawKey, "Query parameter key")
      rejectEmbeddedCredentialPrefix(decKey, "Query parameter key")
      rejectEmbeddedCredentialPrefix(rawVal, "Query parameter value")
      rejectEmbeddedCredentialPrefix(decVal, "Query parameter value")
      out += EncodedPair(
        PaymosCheckoutUrlValidator.rfc3986Encode(decKey),
        PaymosCheckoutUrlValidator.rfc3986Encode(decVal)
      )
    out.toVector

  private def rejectEmbeddedCredentialPrefix(value: String, label: String): Unit =
    if value == null || value.isEmpty then return
    val mp = PaymosCheckoutUrlValidator.inspectMultiPassBestEffort(value)
    if mp.exceededMaxPasses then
      throw new IllegalArgumentException(s"$label contains deeply nested percent-encoding.")
    for pass <- mp.passes do
      if PaymosRedactor.containsControlChar(pass) then
        throw new IllegalArgumentException(s"$label must not contain control characters.")
      if PaymosCheckoutUrlValidator.containsDisallowedCredentialPrefix(pass) then
        throw new IllegalArgumentException(s"$label must not contain Paymos credential prefixes.")

  private def rejectActiveSecretInParams(params: Seq[(String, String)], apiSecret: String): Unit =
    if params == null || params.isEmpty || apiSecret == null || apiSecret.isEmpty then return
    for (k, v) <- params do
      rejectActiveSecretInComponent(k, apiSecret, "Query parameter key")
      rejectActiveSecretInComponent(v, apiSecret, "Query parameter value")

  private def rejectActiveSecretInComponent(component: String, apiSecret: String, label: String): Unit =
    if component == null || component.isEmpty || apiSecret == null || apiSecret.isEmpty then return
    val secretBytes = apiSecret.getBytes(StandardCharsets.UTF_8)
    val encodedUpper = PaymosRedactor.rfc3986EncodeBytes(secretBytes, uppercaseHex = true)
    val encodedLower = PaymosRedactor.rfc3986EncodeBytes(secretBytes, uppercaseHex = false)
    if component.contains(apiSecret) || component.contains(encodedUpper) || component.contains(encodedLower) then
      throw new IllegalArgumentException(s"$label must not contain the API signing secret.")
    for variant <- PaymosRedactor.decodeEscapedVariants(component) do
      if variant.contains(apiSecret) || variant.contains(encodedUpper) || variant.contains(encodedLower) then
        throw new IllegalArgumentException(s"$label must not contain an encoded API signing secret.")
