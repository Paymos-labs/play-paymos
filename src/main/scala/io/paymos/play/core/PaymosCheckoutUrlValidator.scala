package io.paymos.play.core

import java.io.ByteArrayOutputStream
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.{CharacterCodingException, CodingErrorAction, StandardCharsets}
import java.util.regex.Pattern
import scala.collection.mutable

/** Strict Paymos Hosted Checkout URL allowlist validator, API origin lock, API path validator,
  * identifier validator, and RFC 3986 percent-encoding engine.
  *
  * Hosted Checkout URLs are strictly allowlisted to:
  *   - `https://checkout.paymos.io/invoice/{id}`
  *   - `https://pay.paymos.io/i/{id}`
  *
  * where `{id}` is `1..128` ASCII `[A-Za-z0-9_-]` rejecting separator-anchored Paymos credential
  * prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`) while allowing valid English IDs such
  * as `inv_orders_live_1` and `inv_desk_live_1`.
  */
object PaymosCheckoutUrlValidator:

  /** Maximum permitted URL or request path length in characters. */
  val MaxUrlLength: Int = 2048

  /** Maximum percent-decoding passes allowed before failing closed on deeply nested encoding. */
  val MaxDecodePasses: Int = 6

  private val SafeCheckoutIdPattern: Pattern = Pattern.compile("\\A[A-Za-z0-9_-]{1,128}\\z")
  private val SafeIdentifierPattern: Pattern = Pattern.compile("\\A[A-Za-z0-9_\\-.:]{1,128}\\z")
  private val LoopbackOriginPattern: Pattern =
    Pattern.compile("\\Ahttp://(127\\.0\\.0\\.1|localhost|\\[::1]):([1-9][0-9]{0,4})/?\\z")
  private val ForbiddenPathPercentPattern: Pattern =
    Pattern.compile("(?i)%(?:2e|2f|3b|5c|3f|23|0[0-9a-f]|1[0-9a-f]|7f)")

  /** Result of bounded multi-pass percent-decoding (raw pass 0 through pass 6). */
  final case class MultiPassResult(passes: Vector[String], exceededMaxPasses: Boolean)

  /** Strictly locks the Paymos Merchant API origin to `https://api.paymos.io`. */
  def validateApiOrigin(baseUrl: String): String =
    validateApiBaseUrl(baseUrl, allowInsecureLoopback = false)

  /** Validates and normalizes the Paymos Merchant API base URL.
    *
    * Production and Sandbox traffic share the single canonical host `https://api.paymos.io`.
    * Cleartext loopback origins (`http://127.0.0.1:<port>`, `http://localhost:<port>`,
    * `http://[::1]:<port>`) are allowed ONLY when `allowInsecureLoopback = true`.
    */
  def validateApiBaseUrl(baseUrl: String, allowInsecureLoopback: Boolean = false): String =
    if baseUrl == null ||
      baseUrl.isEmpty ||
      baseUrl.length > MaxUrlLength ||
      !isPrintableAsciiOnly(baseUrl) ||
      containsBaseUrlForbiddenChars(baseUrl)
    then
      throw new IllegalArgumentException(
        s"API origin is strictly locked to ${PaymosCatalog.ApiBaseUrl}."
      )

    if baseUrl == PaymosCatalog.ApiBaseUrl || baseUrl == s"${PaymosCatalog.ApiBaseUrl}/" then
      return PaymosCatalog.ApiBaseUrl

    if allowInsecureLoopback then
      val matcher = LoopbackOriginPattern.matcher(baseUrl)
      if matcher.matches() then
        val host = matcher.group(1)
        val port = matcher.group(2).toInt
        if port < 1 || port > 65535 then
          throw new IllegalArgumentException("Loopback API port is out of range (1..65535).")
        val uri =
          try URI.create(baseUrl)
          catch
            case _: IllegalArgumentException =>
              throw new IllegalArgumentException("API base URL is not a valid URI.")
        val rawPath = uri.getRawPath
        if uri.getScheme == "http" &&
          uri.getRawUserInfo == null &&
          uri.getRawQuery == null &&
          uri.getRawFragment == null &&
          (rawPath == null || rawPath.isEmpty || rawPath == "/")
        then return s"http://$host:$port"

    throw new IllegalArgumentException(
      s"API origin is strictly locked to ${PaymosCatalog.ApiBaseUrl} " +
        "(loopback HTTP requires explicit allowInsecureLoopback = true)."
    )

  /** Returns `true` iff `baseUrl` is strictly `https://api.paymos.io`. */
  def isPaymosApiOrigin(baseUrl: String): Boolean =
    try validateApiOrigin(baseUrl) == PaymosCatalog.ApiBaseUrl
    catch case _: IllegalArgumentException => false

  /** Strictly validates an API request path against traversal, matrix params (`;`), smuggling,
    * disallowed URI delimiters, multi-pass percent-encoding tricks (> 6 passes), and anchored
    * Paymos credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`), while allowing
    * valid English resource IDs such as `inv_orders_live_1` and `inv_desk_live_1`.
    */
  def validateApiPath(path: String): String =
    if path == null ||
      path.isEmpty ||
      path.length > MaxUrlLength ||
      path.charAt(0) != '/' ||
      !isPrintableAsciiOnly(path) ||
      containsDisallowedUriDelimiter(path) ||
      path.contains("//") ||
      path.indexOf('\\') >= 0 ||
      path.indexOf('?') >= 0 ||
      path.indexOf('#') >= 0 ||
      path.indexOf(';') >= 0 ||
      hasMalformedPercentEscape(path) ||
      ForbiddenPathPercentPattern.matcher(path).find()
    then
      throw new IllegalArgumentException(
        "API request path must start with '/' and contain only safe printable ASCII segments without ';', '?', '#', '\\', or encoded controls."
      )

    if hasDotSegment(path) then
      throw new IllegalArgumentException("API request path must not contain '.' or '..' segments.")

    if containsDisallowedCredentialPrefix(path) then
      throw new IllegalArgumentException(
        "API request path must not contain embedded Paymos credential prefixes."
      )

    val parsedUri =
      try URI.create(PaymosCatalog.ApiBaseUrl + path)
      catch
        case _: IllegalArgumentException =>
          throw new IllegalArgumentException("API request path is not a valid RFC 3986 URI path.")

    if parsedUri.getRawPath != path || parsedUri.getRawQuery != null || parsedUri.getRawFragment != null then
      throw new IllegalArgumentException("API request path failed canonical URI verification.")

    // Validate each segment individually across up to 6 strict UTF-8 percent-decode passes.
    for segment <- path.split("/", -1) do
      if segment == "." || segment == ".." then
        throw new IllegalArgumentException("API request path must not contain '.' or '..' segments.")
      val segPasses = inspectMultiPassPercentStrict(segment)
      if segPasses.exceededMaxPasses then
        throw new IllegalArgumentException("API request path contains deeply nested percent-encoding.")
      for decoded <- segPasses.passes do
        if decoded == "." || decoded == ".." ||
          decoded.indexOf('/') >= 0 ||
          decoded.indexOf('\\') >= 0 ||
          decoded.indexOf('?') >= 0 ||
          decoded.indexOf('#') >= 0 ||
          decoded.indexOf(';') >= 0 ||
          PaymosRedactor.containsControlChar(decoded) ||
          containsDisallowedUriDelimiter(decoded)
        then
          throw new IllegalArgumentException(
            "API request path contains disallowed percent-encoded characters."
          )
        if containsDisallowedCredentialPrefix(decoded) then
          throw new IllegalArgumentException(
            "API request path must not contain embedded Paymos credential prefixes."
          )

    // Also validate the full path across up to 6 strict UTF-8 percent-decode passes.
    val fullPasses = inspectMultiPassPercentStrict(path)
    if fullPasses.exceededMaxPasses then
      throw new IllegalArgumentException("API request path contains deeply nested percent-encoding.")
    for decodedPath <- fullPasses.passes do
      if !isPrintableAsciiOnly(decodedPath) ||
        containsDisallowedUriDelimiter(decodedPath) ||
        decodedPath.contains("//") ||
        decodedPath.indexOf('\\') >= 0 ||
        decodedPath.indexOf('?') >= 0 ||
        decodedPath.indexOf('#') >= 0 ||
        decodedPath.indexOf(';') >= 0 ||
        hasDotSegment(decodedPath) ||
        containsDisallowedCredentialPrefix(decodedPath) ||
        ForbiddenPathPercentPattern.matcher(decodedPath).find()
      then
        throw new IllegalArgumentException(
          "API request path failed multi-pass traversal, matrix-param, or credential validation."
        )

    path

  /** Validates a Paymos invoice identifier (`1..128` ASCII `[A-Za-z0-9_-]`) rejecting anchored
    * credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`) while allowing valid
    * English identifiers like `inv_orders_live_1` and `inv_desk_live_1`.
    */
  def validateInvoiceId(invoiceId: String): String =
    if invoiceId == null || !SafeCheckoutIdPattern.matcher(invoiceId).matches() then
      throw new IllegalArgumentException(
        "invoiceId must be 1..128 ASCII letters, digits, underscores, or hyphens."
      )
    if containsDisallowedCredentialPrefix(invoiceId) || PaymosRedactor.redact(invoiceId) != invoiceId then
      throw new IllegalArgumentException(
        "invoiceId must not contain embedded Paymos credential prefixes."
      )
    invoiceId

  /** Validates a safe Paymos event or external identifier (`1..128` ASCII `[A-Za-z0-9_.:-]`). */
  def validateSafeIdentifier(value: String, label: String): String =
    if value == null then throw new IllegalArgumentException(s"$label is required.")
    if PaymosRedactor.containsControlChar(value) || PaymosRedactor.containsUnpairedSurrogate(value) then
      throw new IllegalArgumentException(
        s"$label must not contain control characters or unpaired surrogates."
      )
    if value.trim.isEmpty then throw new IllegalArgumentException(s"$label is required.")
    val trimmed = value.trim
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") then
      throw new IllegalArgumentException(s"$label must not contain dot path segments.")
    if !SafeIdentifierPattern.matcher(trimmed).matches() then
      throw new IllegalArgumentException(
        s"$label must be 1..128 characters using letters, digits, '-', '_', '.', or ':'."
      )
    if containsDisallowedCredentialPrefix(trimmed) then
      throw new IllegalArgumentException(
        s"$label must not contain embedded Paymos credential prefixes."
      )
    trimmed

  /** Returns `true` iff `url` strictly matches `https://checkout.paymos.io/invoice/{id}`
    * or `https://pay.paymos.io/i/{id}`.
    */
  def isValidCheckoutUrl(url: String): Boolean =
    diagnoseCheckoutUrl(url).isEmpty

  /** Diagnoses why a candidate Hosted Checkout URL fails strict allowlist validation,
    * or returns `None` if valid.
    */
  def diagnoseCheckoutUrl(url: String): Option[String] =
    try
      validateCheckoutUrl(url)
      None
    catch case ex: IllegalArgumentException => Some(ex.getMessage)

  /** Strictly validates and parses a canonical Paymos Hosted Checkout URL. */
  def validateCheckoutUrl(url: String): URI =
    if url == null || url.isEmpty || url.length > MaxUrlLength then
      throw new IllegalArgumentException(
        s"Checkout URL must be a non-empty canonical URL within $MaxUrlLength characters."
      )
    if !isPrintableAsciiOnly(url) then
      throw new IllegalArgumentException(
        "Checkout URL must contain only printable ASCII characters without whitespace or controls."
      )
    if url.indexOf('?') >= 0 then
      throw new IllegalArgumentException("Checkout URL must not contain a query string ('?').")
    if url.indexOf('#') >= 0 then
      throw new IllegalArgumentException("Checkout URL must not contain a fragment ('#').")
    if url.indexOf('%') >= 0 then
      throw new IllegalArgumentException("Checkout URL must not contain percent-encoding ('%').")
    if url.indexOf('@') >= 0 then
      throw new IllegalArgumentException("Checkout URL must not contain userinfo ('@').")
    if url.indexOf(';') >= 0 || url.indexOf('\\') >= 0 || containsDisallowedUriDelimiter(url) then
      throw new IllegalArgumentException("Checkout URL contains disallowed URI delimiter characters.")
    if !url.startsWith("https://") then
      throw new IllegalArgumentException("Checkout URL must use https://.")

    val afterScheme = url.substring("https://".length)
    val slashIdx = afterScheme.indexOf('/')
    if slashIdx <= 0 then
      throw new IllegalArgumentException("Checkout URL must include a canonical checkout path.")

    val rawAuthority = afterScheme.substring(0, slashIdx)
    if rawAuthority.indexOf(':') >= 0 then
      throw new IllegalArgumentException("Checkout URL must not specify an explicit port.")
    if rawAuthority.endsWith(".") then
      throw new IllegalArgumentException("Checkout URL host must not have a trailing dot.")

    val (expectedHost, expectedPrefix) =
      if rawAuthority == PaymosCatalog.CheckoutHost then (PaymosCatalog.CheckoutHost, "/invoice/")
      else if rawAuthority == PaymosCatalog.ShortCheckoutHost then (PaymosCatalog.ShortCheckoutHost, "/i/")
      else
        throw new IllegalArgumentException(
          "Checkout URL host must be checkout.paymos.io or pay.paymos.io."
        )

    val rawPath = afterScheme.substring(slashIdx)
    if rawPath.contains("..") || rawPath.contains("//") then
      throw new IllegalArgumentException("Checkout URL path must not contain traversal or empty segments.")
    if !rawPath.startsWith(expectedPrefix) then
      throw new IllegalArgumentException(s"Checkout URL path must start with $expectedPrefix.")

    val safeId = rawPath.substring(expectedPrefix.length)
    validateInvoiceId(safeId)
    if containsDisallowedCredentialPrefix(url) then
      throw new IllegalArgumentException(
        "Checkout URL must not contain embedded Paymos credential prefixes."
      )

    val uri =
      try URI.create(url)
      catch case _: IllegalArgumentException => throw new IllegalArgumentException("Checkout URL is not a valid URI.")

    if uri.getScheme != "https" ||
      uri.getHost != expectedHost ||
      uri.getPort != -1 ||
      uri.getRawUserInfo != null ||
      uri.getRawQuery != null ||
      uri.getRawFragment != null ||
      uri.getRawPath != rawPath
    then throw new IllegalArgumentException("Checkout URL failed canonical URI verification.")

    uri

  /** Builds a validated canonical Paymos Hosted Checkout URL. */
  def buildCheckoutUrl(invoiceId: String, short: Boolean = false): String =
    val cleanId = validateInvoiceId(invoiceId)
    val prefix = if short then PaymosCatalog.ShortCheckoutBaseUrl else PaymosCatalog.CheckoutBaseUrl
    validateCheckoutUrl(prefix + cleanId).toString

  /** Validates and RFC 3986-encodes a single URL path segment. */
  def encodePathSegment(segment: String): String =
    if segment == null || segment.trim.isEmpty then
      throw new IllegalArgumentException("Path segment is required.")
    val clean = segment.trim
    if clean == "." || clean == ".." ||
      clean.indexOf('/') >= 0 ||
      clean.indexOf('\\') >= 0 ||
      clean.indexOf('?') >= 0 ||
      clean.indexOf('#') >= 0 ||
      clean.indexOf(';') >= 0 ||
      PaymosRedactor.containsControlChar(clean) ||
      PaymosRedactor.containsUnpairedSurrogate(clean)
    then throw new IllegalArgumentException("Path segment contains disallowed characters.")
    if containsDisallowedCredentialPrefix(clean) then
      throw new IllegalArgumentException("Path segment must not contain Paymos credential prefixes.")
    rfc3986Encode(clean)

  /** RFC 3986 percent-encodes a UTF-8 string keeping only unreserved chars (`A-Z a-z 0-9 - . _ ~`). */
  def rfc3986Encode(value: String): String =
    if value == null then
      throw new IllegalArgumentException("Value to RFC 3986 encode must not be null.")
    if PaymosRedactor.containsUnpairedSurrogate(value) then
      throw new IllegalArgumentException(
        "Value to RFC 3986 encode must not contain unpaired UTF-16 surrogates."
      )
    PaymosRedactor.rfc3986EncodeBytes(value.getBytes(StandardCharsets.UTF_8), uppercaseHex = true)

  /** Returns `true` iff every character is printable non-space ASCII (`0x21..0x7E`). */
  def isPrintableAsciiOnly(value: String): Boolean =
    PaymosRedactor.isPrintableAsciiOnly(value)

  /** Strict multi-pass percent-decoding (up to 6 passes), failing on malformed escapes or invalid UTF-8. */
  def inspectMultiPassPercentStrict(value: String): MultiPassResult =
    if value == null then throw new IllegalArgumentException("Value must not be null.")
    if PaymosRedactor.containsUnpairedSurrogate(value) then
      throw new IllegalArgumentException("Value must not contain unpaired UTF-16 surrogates.")
    val passes = mutable.ArrayBuffer[String](value)
    if value.indexOf('%') < 0 then return MultiPassResult(passes.toVector, exceededMaxPasses = false)
    var current = value
    var pass = 0
    while pass < MaxDecodePasses do
      if hasMalformedPercentEscape(current) then
        throw new IllegalArgumentException("Malformed percent-encoding sequence.")
      val decoded = decodePercentStrictUtf8(current)
      if decoded == current then return MultiPassResult(passes.toVector, exceededMaxPasses = false)
      passes += decoded
      current = decoded
      pass += 1
    if current.indexOf('%') >= 0 then
      if hasMalformedPercentEscape(current) then
        throw new IllegalArgumentException("Malformed percent-encoding sequence.")
      val probe = decodePercentStrictUtf8(current)
      if probe != current then return MultiPassResult(passes.toVector, exceededMaxPasses = true)
    MultiPassResult(passes.toVector, exceededMaxPasses = false)

  /** Best-effort multi-pass percent-decoding for inspection of arbitrary text values. */
  private[core] def inspectMultiPassBestEffort(value: String): MultiPassResult =
    if value == null then return MultiPassResult(Vector.empty, exceededMaxPasses = false)
    val passes = mutable.ArrayBuffer[String](value)
    var current = value
    var pass = 0
    while pass < MaxDecodePasses do
      if !hasValidPercentEscape(current) then
        return MultiPassResult(passes.toVector, exceededMaxPasses = false)
      val next = decodeValidPercentRunsOnce(current)
      if next == current then
        return MultiPassResult(passes.toVector, exceededMaxPasses = false)
      passes += next
      current = next
      pass += 1
    val stillDecodes = hasValidPercentEscape(current) && decodeValidPercentRunsOnce(current) != current
    MultiPassResult(passes.toVector, exceededMaxPasses = stillDecodes)

  private[core] def containsDisallowedCredentialPrefix(value: String): Boolean =
    PaymosRedactor.containsAnchoredSecretPrefix(value) ||
      PaymosRedactor.containsAnchoredShortKeyPrefix(value)

  private[core] def containsDisallowedUriDelimiter(value: String): Boolean =
    var i = 0
    val len = value.length
    while i < len do
      value.charAt(i) match
        case '{' | '}' | '[' | ']' | '|' | '^' | '<' | '>' | '"' | '`' | '\'' => return true
        case _                                                                =>
      i += 1
    false

  private[core] def hasMalformedPercentEscape(value: String): Boolean =
    var i = 0
    val len = value.length
    while i < len do
      if value.charAt(i) == '%' then
        if i + 2 >= len || hexDigit(value.charAt(i + 1)) < 0 || hexDigit(value.charAt(i + 2)) < 0 then
          return true
      i += 1
    false

  private def hasValidPercentEscape(value: String): Boolean =
    if value == null then false
    else
      var i = 0
      val len = value.length
      while i + 2 < len do
        if value.charAt(i) == '%' && hexDigit(value.charAt(i + 1)) >= 0 && hexDigit(value.charAt(i + 2)) >= 0 then
          return true
        i += 1
      false

  private[core] def decodePercentStrictUtf8(value: String): String =
    val len = value.length
    val out = new ByteArrayOutputStream(len)
    var i = 0
    while i < len do
      val c = value.charAt(i)
      if c == '%' then
        if i + 2 >= len then throw new IllegalArgumentException("Malformed percent-escape sequence.")
        val hi = hexDigit(value.charAt(i + 1))
        val lo = hexDigit(value.charAt(i + 2))
        if hi < 0 || lo < 0 then throw new IllegalArgumentException("Malformed percent-escape sequence.")
        out.write((hi << 4) | lo)
        i += 3
      else if c < 0x80 then
        out.write(c.toInt)
        i += 1
      else if Character.isHighSurrogate(c) then
        if i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1)) then
          throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.")
        out.writeBytes(value.substring(i, i + 2).getBytes(StandardCharsets.UTF_8))
        i += 2
      else if Character.isLowSurrogate(c) then
        throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.")
      else
        out.writeBytes(String.valueOf(c).getBytes(StandardCharsets.UTF_8))
        i += 1
    try
      StandardCharsets.UTF_8
        .newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(out.toByteArray))
        .toString
    catch
      case _: CharacterCodingException =>
        throw new IllegalArgumentException("Invalid UTF-8 percent-encoded sequence.")

  private def decodeValidPercentRunsOnce(value: String): String =
    val len = value.length
    val out = new java.lang.StringBuilder(len)
    var i = 0
    while i < len do
      if i + 2 < len && value.charAt(i) == '%' && hexDigit(value.charAt(i + 1)) >= 0 && hexDigit(value.charAt(i + 2)) >= 0 then
        val run = new ByteArrayOutputStream()
        while i + 2 < len && value.charAt(i) == '%' && hexDigit(value.charAt(i + 1)) >= 0 && hexDigit(value.charAt(i + 2)) >= 0 do
          run.write((hexDigit(value.charAt(i + 1)) << 4) | hexDigit(value.charAt(i + 2)))
          i += 3
        try
          out.append(
            StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPLACE)
              .onUnmappableCharacter(CodingErrorAction.REPLACE)
              .decode(ByteBuffer.wrap(run.toByteArray))
          )
        catch case _: CharacterCodingException => out.append('\ufffd')
      else
        out.append(value.charAt(i))
        i += 1
    out.toString

  private def hasDotSegment(path: String): Boolean =
    path.split("/", -1).exists(seg => seg == "." || seg == "..")

  private def containsBaseUrlForbiddenChars(value: String): Boolean =
    var i = 0
    val len = value.length
    while i < len do
      value.charAt(i) match
        case '{' | '}' | '|' | '^' | '<' | '>' | '"' | '`' | '\'' | '\\' | '?' | '#' | '@' | '%' | ';' =>
          return true
        case _ =>
      i += 1
    false

  private def hexDigit(c: Char): Int =
    if c >= '0' && c <= '9' then c - '0'
    else if c >= 'a' && c <= 'f' then c - 'a' + 10
    else if c >= 'A' && c <= 'F' then c - 'A' + 10
    else -1
