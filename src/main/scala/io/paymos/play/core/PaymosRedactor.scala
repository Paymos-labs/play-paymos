package io.paymos.play.core

import java.nio.ByteBuffer
import java.nio.charset.{CharacterCodingException, CodingErrorAction, StandardCharsets}
import java.util.Locale
import java.util.regex.Pattern
import scala.collection.mutable

/** Strictly O(N) linear-time, fail-closed secret redactor, API credential validator,
  * key masker, and control-character scrubber for Paymos Play integrations.
  *
  * Defeats:
  *   - Pass-0 prefix blinding via multi-pass mapped decode views (raw + up to 6 passes of
  *     `%XX`, `\u{000...HEX}`, 8-hex `\UXXXXXXXX` decoded before 4-hex `\uXXXX`, surrogate pairs,
  *     `\xXX`, `\/`, `\"`, `\'`, control escapes, and double-escaped backslashes).
  *   - ANSI CSI/OSC and C0/C1/DEL/NUL splice evasion (both in `redact` via mapped control-stripped
  *     views and in `sanitizeForDisplay` via explicit-only control-secret pre-scrub + scrub +
  *     full redact).
  *   - Colon-separated auth schemes (`Bearer:`, `Basic:`, `Token:`, `HMAC-SHA256:`), quoted and
  *     adjacent auth schemes, trailing ellipsis after `Basic` tokens, `v1=<64-hex>z` glued suffixes,
  *     and single-`=` Base64 tokens inside JSON/quoted strings via O(N) line-scoped quote-parity
  *     tracking (ignoring English contractions) while preserving genuine RFC 9110 challenges.
  *   - Deeply nested escape evasion (> 6 passes) or residual sensitive material on post-check,
  *     failing closed to `[REDACTED]`.
  */
object PaymosRedactor:

  /** Canonical redaction placeholder. */
  val Redacted: String = "[REDACTED]"

  /** Minimum length required for explicit caller secrets to avoid corrupting prose. */
  val MinExplicitSecretLength: Int = 6

  /** Maximum accepted length for Paymos API keys and secrets. */
  val MaxCredentialLength: Int = 256

  /** Maximum escape-decoding passes before failing closed to `[REDACTED]`. */
  val MaxDecodePasses: Int = 6

  /** Maximum ANSI string payload (OSC/DCS/SOS/PM/APC) length scanned before treating ESC as lone. */
  private val MaxAnsiStringPayloadLen: Int = 4096

  private val RedactedUpper: String = Redacted.toUpperCase(Locale.ROOT)
  private val MaxChallengeParamValueLen: Int = 256

  /** Canonical Paymos credential prefixes. */
  val CredentialPrefixes: Vector[String] = Vector(
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "rs_live_",
    "rs_test_",
    "whsec_",
    "wgt_"
  )

  /** RFC 9110 authentication challenge parameter names preserved only when validly quoted. */
  val ChallengeParamNames: Set[String] = Set(
    "realm",
    "charset",
    "error",
    "error_description",
    "error_uri",
    "scope"
  )

  private val MaxChallengeParamLen: Int = ChallengeParamNames.map(_.length).max

  private val AuthProseStopwords: Set[String] = Set(
    "authentication",
    "authorization",
    "basic",
    "bearer",
    "credentials",
    "credential",
    "token",
    "tokens",
    "header",
    "headers",
    "scheme",
    "signature",
    "signing",
    "secret",
    "verification",
    "digest",
    "validation",
    "setup",
    "mode",
    "access",
    "auth",
    "request",
    "payload",
    "mismatch",
    "missing",
    "invalid",
    "required",
    "failed",
    "error",
    "paymos",
    "expired",
    "revoked",
    "refreshed",
    "format",
    "type",
    "prefix",
    "length",
    "status"
  )

  private val ApiKeyPattern: Pattern =
    Pattern.compile("\\A(pk|rk)_(live|test)_([!-9;-~]+)\\z")

  private val ApiSecretPattern: Pattern =
    Pattern.compile("\\Ask_(live|test)_([\\x21-\\x7e]+)\\z")

  private val WebhookSecretPattern: Pattern =
    Pattern.compile("\\Awhsec_[\\x21-\\x7e]+\\z")

  private val AnchoredSecretPrefixPattern: Pattern =
    Pattern.compile("(?i)(?:\\A|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)")

  private val AnchoredShortKeyPrefixPattern: Pattern =
    Pattern.compile("(?i)(?:\\A|[^A-Za-z0-9])(?:pk|rk|sk|rs|whsec|wgt)_")

  /** Paymos Merchant API key role determined by prefix. */
  enum KeyRole(val displayName: String):
    case Payment extends KeyRole("Payment")
    case Payout extends KeyRole("Payout")

  /** Paymos environment determined purely by API key/secret prefix on `https://api.paymos.io`. */
  enum KeyEnvironment(val displayName: String):
    case Live extends KeyEnvironment("Live")
    case Sandbox extends KeyEnvironment("Sandbox")

  /** Validated metadata parsed from a Paymos Merchant API key. */
  final case class KeyMetadata(
      role: KeyRole,
      environment: KeyEnvironment,
      maskedKey: String
  )

  private enum AuthSchemeKind:
    case Bearer, Basic, Token, Hmac

  private final case class MappedView(
      cps: Array[Int],
      origStarts: Array[Int],
      origEnds: Array[Int]
  )

  private final case class Span(start: Int, end: Int)

  // ---------------------------------------------------------------------------
  // Credential classification, validation, and masking
  // ---------------------------------------------------------------------------

  /** Validates and classifies a Paymos Merchant API key (`pk_live_*`, `pk_test_*`, `rk_live_*`,
    * `rk_test_*`). Rejects widget keys (`wgt_*`), uppercase prefixes, whitespace, colons,
    * controls, and lone UTF-16 surrogates.
    */
  def classifyApiKey(apiKey: String): KeyMetadata =
    if apiKey == null || apiKey.isEmpty then
      throw new IllegalArgumentException("API key is required.")
    if apiKey.length > MaxCredentialLength then
      throw new IllegalArgumentException("API key exceeds maximum allowed length.")
    if containsWhitespaceOrControl(apiKey) || containsUnpairedSurrogate(apiKey) ||
      !isPrintableAsciiOnly(apiKey) || apiKey.indexOf(':') >= 0
    then
      throw new IllegalArgumentException(
        "API key must contain printable ASCII characters without ':', whitespace, or controls."
      )
    if startsWithAsciiCi(apiKey, 0, "wgt_") then
      throw new IllegalArgumentException(
        "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
      )
    val matcher = ApiKeyPattern.matcher(apiKey)
    if !matcher.matches() then
      throw new IllegalArgumentException(
        "API key must use a strict lowercase prefix: 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_'."
      )
    val role = if matcher.group(1) == "pk" then KeyRole.Payment else KeyRole.Payout
    val env = if matcher.group(2) == "live" then KeyEnvironment.Live else KeyEnvironment.Sandbox
    KeyMetadata(role, env, maskKey(apiKey))

  /** Validates a Paymos Merchant API signing secret (`sk_live_*` or `sk_test_*`) without echoing it. */
  def validateApiSecret(apiSecret: String): KeyEnvironment =
    if apiSecret == null || apiSecret.isEmpty then
      throw new IllegalArgumentException("API secret is required.")
    if apiSecret.length > MaxCredentialLength then
      throw new IllegalArgumentException("API secret exceeds maximum allowed length.")
    if containsWhitespaceOrControl(apiSecret) || containsUnpairedSurrogate(apiSecret) ||
      !isPrintableAsciiOnly(apiSecret)
    then
      throw new IllegalArgumentException(
        "API secret must contain printable non-whitespace ASCII characters without controls."
      )
    val matcher = ApiSecretPattern.matcher(apiSecret)
    if !matcher.matches() then
      throw new IllegalArgumentException(
        "API secret must use a strict lowercase prefix: 'sk_live_' or 'sk_test_'."
      )
    if matcher.group(1) == "live" then KeyEnvironment.Live else KeyEnvironment.Sandbox

  /** Validates that `apiKey` and `apiSecret` are valid and belong to the same environment. */
  def validateCredentialPair(apiKey: String, apiSecret: String): KeyMetadata =
    val meta = classifyApiKey(apiKey)
    val secretEnv = validateApiSecret(apiSecret)
    if meta.environment != secretEnv then
      throw new IllegalArgumentException(
        "API key and API secret environments must match (live with sk_live_, test with sk_test_)."
      )
    meta

  /** Validates a Paymos webhook signing secret (`whsec_<printable-ascii>`). */
  def validateWebhookSecret(secret: String): String =
    if !isValidWebhookSecret(secret) then
      throw new IllegalArgumentException(
        "Webhook secret must match whsec_<printable-ascii> without whitespace or controls."
      )
    secret

  /** Returns `true` iff `secret` is a valid Paymos `whsec_*` webhook signing secret. */
  def isValidWebhookSecret(secret: String): Boolean =
    secret != null &&
      secret.nonEmpty &&
      secret.length <= MaxCredentialLength &&
      !containsWhitespaceOrControl(secret) &&
      !containsUnpairedSurrogate(secret) &&
      WebhookSecretPattern.matcher(secret).matches()

  /** Returns a log-safe masked representation of a Paymos key (e.g., `pk_test_****`).
    * Fails closed with `"(invalid)"` if controls or unpaired surrogates are present.
    */
  def maskKey(key: String): String =
    if key == null || key.trim.isEmpty then "(not configured)"
    else if containsControlChar(key) || containsUnpairedSurrogate(key) then "(invalid)"
    else
      val scrubbed = scrubControlChars(key).trim
      if scrubbed.isEmpty then "(not configured)"
      else
        CredentialPrefixes.find(p => startsWithAsciiCi(scrubbed, 0, p)) match
          case Some(prefix) => scrubbed.substring(0, prefix.length) + "****"
          case None =>
            if scrubbed.length <= 4 then "****"
            else
              var prefixLen = 4
              if Character.isHighSurrogate(scrubbed.charAt(prefixLen - 1)) then
                prefixLen -= 1
              if prefixLen == 0 then "****"
              else scrubbed.substring(0, prefixLen) + "****"

  // ---------------------------------------------------------------------------
  // Character / prefix inspection predicates
  // ---------------------------------------------------------------------------

  /** Returns `true` if `value` contains an anchored Paymos credential prefix. */
  def containsAnchoredSecretPrefix(value: String): Boolean =
    value != null && value.nonEmpty && AnchoredSecretPrefixPattern.matcher(value).find()

  /** Returns `true` if `value` contains a separator-anchored short Paymos credential prefix
    * (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`), while allowing English IDs such as
    * `inv_orders_live_1` and `inv_desk_live_1`.
    */
  def containsAnchoredShortKeyPrefix(value: String): Boolean =
    value != null && value.nonEmpty && AnchoredShortKeyPrefixPattern.matcher(value).find()

  /** Returns `true` if `value` contains C0 (`0x00..0x1F`), DEL (`0x7F`), C1 (`0x80..0x9F`),
    * or Unicode line/paragraph separators (`U+2028`, `U+2029`).
    */
  def containsControlChar(value: String): Boolean =
    if value == null then false
    else
      var i = 0
      val len = value.length
      while i < len do
        if isDisallowedControlCode(value.charAt(i).toInt) then return true
        i += 1
      false

  /** Returns `true` if `value` contains any unpaired UTF-16 high or low surrogate. */
  def containsUnpairedSurrogate(value: String): Boolean =
    if value == null then false
    else
      var i = 0
      val len = value.length
      while i < len do
        val c = value.charAt(i)
        if Character.isHighSurrogate(c) then
          if i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1)) then return true
          i += 2
        else if Character.isLowSurrogate(c) then return true
        else i += 1
      false

  /** Returns `true` if `value` contains any whitespace or disallowed control character. */
  def containsWhitespaceOrControl(value: String): Boolean =
    if value == null then false
    else
      var i = 0
      val len = value.length
      while i < len do
        val c = value.charAt(i)
        if c == ' ' || isDisallowedControlCode(c.toInt) || Character.isWhitespace(c) then
          return true
        i += 1
      false

  /** Strips ANSI ECMA-48 escape sequences (CSI, bounded OSC/DCS/SOS/PM/APC, nF intermediate
    * sequences, 2-byte ESC sequences, and 8-bit C1 CSI/OSC/DCS/SOS/PM/APC), lone UTF-16
    * surrogates, and C0/DEL/C1/line-separator control characters in strict O(N) time.
    */
  def scrubControlChars(text: String): String =
    if text == null || text.isEmpty then ""
    else
      val len = text.length
      val out = new java.lang.StringBuilder(len)
      val oscScanner = new BoundedStringTermScanner(allowBel = true)
      val stScanner = new BoundedStringTermScanner(allowBel = false)
      var i = 0
      while i < len do
        val c = text.charAt(i)
        if Character.isHighSurrogate(c) then
          if i + 1 < len && Character.isLowSurrogate(text.charAt(i + 1)) then
            out.append(c)
            out.append(text.charAt(i + 1))
            i += 2
          else i += 1
        else if Character.isLowSurrogate(c) then i += 1
        else if isAnsiIntroducerCode(c.toInt) then
          val nextIdx = skipAnsiSequenceInString(text, len, i, oscScanner, stScanner)
          i = if nextIdx > i then nextIdx else i + 1
        else if c == '\r' || c == '\n' || c == '\t' || c == '\u2028' || c == '\u2029' then
          out.append(' ')
          i += 1
        else if !isDisallowedControlCode(c.toInt) then
          out.append(c)
          i += 1
        else i += 1
      out.toString

  // ---------------------------------------------------------------------------
  // Public redaction & display sanitization API
  // ---------------------------------------------------------------------------

  /** Returns bounded multi-pass decoded text variants (raw + percent/JSON/Unicode escapes). */
  def decodeEscapedVariants(text: String): Vector[String] =
    if text == null || text.isEmpty then Vector.empty
    else
      val (views, _) = buildMappedViews(text)
      views.map(v => codePointsToString(v.cps))

  /** Redacts Paymos credentials, auth tokens, webhook `v1=` signatures, and explicit secrets
    * in strictly linear O(N) time. Fails closed to `[REDACTED]` if deeply nested escape evasion
    * (> 6 passes) or residual sensitive material remains on post-check.
    */
  def redact(text: String, explicitSecrets: Seq[String] = Seq.empty): String =
    if text == null || text.isEmpty then ""
    else
      val expanded = expandExplicitSecrets(explicitSecrets)
      val (views, exceededDepth) = buildMappedViews(text)
      if exceededDepth then Redacted
      else
        val allViews = appendControlStrippedViews(views)
        val spans = collectAllSpansAcrossViews(allViews, expanded)
        if spans.isEmpty then text
        else
          val result = applySpans(text, spans)
          val (checkViews, checkExceeded) = buildMappedViews(result)
          if checkExceeded then Redacted
          else
            val allCheckViews = appendControlStrippedViews(checkViews)
            val residual = collectAllSpansAcrossViews(allCheckViews, expanded)
            if residual.nonEmpty then Redacted else result

  /** Redacts secrets and strips ANSI/control characters and lone surrogates for safe single-line
    * logs, errors, and RFC 9457 Problem Details.
    *
    * Runs full multi-view `redact` FIRST (simultaneously scanning raw, decoded, ANSI-only-stripped,
    * full-control-stripped, and bare-control-stripped views before mutating) so raw boundaries
    * (`key\u0000sk_test_...`), ANSI boundaries (`error\u001b[31msk_test_...`), mid-token splices
    * (`sk_test_PART1\u001b[0mPART2`), and control-bearing explicit secrets (`my\u001b[0m\u0001secret_99`)
    * are all merged into complete spans; then strips controls/ANSI via `scrubControlChars`; then
    * executes a final `redact` post-check.
    */
  def sanitizeForDisplay(text: String, explicitSecrets: Seq[String] = Seq.empty): String =
    if text == null || text.isEmpty then ""
    else
      val preRedacted = redact(text, explicitSecrets)
      val scrubbed = scrubControlChars(preRedacted)
      redact(scrubbed, explicitSecrets).trim

  /** Redacts secrets, scrubs controls/surrogates, and safely truncates to at most `maxLen`
    * UTF-16 code units without ever splitting `[REDACTED]` or UTF-16 surrogate pairs.
    */
  def redactAndTruncate(
      text: String,
      maxLen: Int,
      explicitSecrets: Seq[String] = Seq.empty,
      ellipsis: String = "..."
  ): String =
    if maxLen < 0 then
      throw new IllegalArgumentException("maxLen must be a non-negative integer.")
    if ellipsis == null then
      throw new IllegalArgumentException("ellipsis must not be null.")
    if containsUnpairedSurrogate(ellipsis) then
      throw new IllegalArgumentException("ellipsis must not contain unpaired UTF-16 surrogates.")
    if maxLen == 0 || text == null || text.isEmpty then ""
    else
      val sanitized = sanitizeForDisplay(text, explicitSecrets)
      if sanitized.length <= maxLen then sanitized
      else
        val effEllipsis = if ellipsis.length <= maxLen then ellipsis else ""
        var cut = maxLen - effEllipsis.length
        val markerLen = Redacted.length
        var searchPos = 0
        var stop = false
        while !stop do
          val found = sanitized.indexOf(Redacted, searchPos)
          if found < 0 || found >= cut then stop = true
          else if found < cut && cut < found + markerLen then
            cut = found
            stop = true
          else searchPos = found + markerLen
        if effEllipsis.nonEmpty then
          while cut > 0 && sanitized.charAt(cut - 1) == ' ' do cut -= 1
        if cut > 0 && Character.isHighSurrogate(sanitized.charAt(cut - 1)) then
          cut -= 1
        sanitized.substring(0, cut) + effEllipsis

  // ---------------------------------------------------------------------------
  // Strict O(N) ECMA-48 ANSI escape sequence scanners
  // ---------------------------------------------------------------------------

  private def isAnsiIntroducerCode(cp: Int): Boolean =
    cp == 0x1b || cp == 0x9b || cp == 0x9d || cp == 0x90 || cp == 0x98 || cp == 0x9e || cp == 0x9f

  /** Strictly O(N) amortized monotonic terminator scanner for bounded OSC / DCS / SOS / PM / APC
    * payloads (`<= MaxAnsiStringPayloadLen` codepoints, stopping at `\r`/`\n`). Every index is
    * visited at most once across an entire input string even under adversarial repeated `\u001b]`.
    */
  private final class BoundedStringTermScanner(allowBel: Boolean):
    private var foundStart: Int = -1
    private var foundEnd: Int = -1
    private var lineEnd: Int = -1
    private var noTermUntil: Int = 0

    def findEndInString(text: String, len: Int, contentStart: Int): Int =
      if foundStart >= contentStart then
        if foundStart - contentStart <= MaxAnsiStringPayloadLen then return foundEnd
        else return -1
      if contentStart < lineEnd then return -1

      val limit = math.min(len, contentStart + MaxAnsiStringPayloadLen)
      var j = math.max(contentStart, noTermUntil)
      while j < limit do
        val oc = text.charAt(j).toInt
        if oc == '\r' || oc == '\n' then
          lineEnd = j
          noTermUntil = j + 1
          return -1
        if (allowBel && oc == 0x07) || oc == 0x9c then
          foundStart = j
          foundEnd = j + 1
          return foundEnd
        if oc == 0x1b && j + 1 < len && text.charAt(j + 1) == '\\' then
          foundStart = j
          foundEnd = j + 2
          return foundEnd
        j += 1
      if j == len then
        lineEnd = len
        noTermUntil = len
      else
        noTermUntil = j
      -1

    def findEndInCps(cps: Array[Int], len: Int, contentStart: Int): Int =
      if foundStart >= contentStart then
        if foundStart - contentStart <= MaxAnsiStringPayloadLen then return foundEnd
        else return -1
      if contentStart < lineEnd then return -1

      val limit = math.min(len, contentStart + MaxAnsiStringPayloadLen)
      var j = math.max(contentStart, noTermUntil)
      while j < limit do
        val oc = cps(j)
        if oc == '\r'.toInt || oc == '\n'.toInt then
          lineEnd = j
          noTermUntil = j + 1
          return -1
        if (allowBel && oc == 0x07) || oc == 0x9c then
          foundStart = j
          foundEnd = j + 1
          return foundEnd
        if oc == 0x1b && j + 1 < len && cps(j + 1) == '\\'.toInt then
          foundStart = j
          foundEnd = j + 2
          return foundEnd
        j += 1
      if j == len then
        lineEnd = len
        noTermUntil = len
      else
        noTermUntil = j
      -1

  private def skipAnsiSequenceInString(
      text: String,
      len: Int,
      i: Int,
      oscScanner: BoundedStringTermScanner,
      stScanner: BoundedStringTermScanner
  ): Int =
    val cp = text.charAt(i).toInt
    if cp == 0x1b then
      if i + 1 >= len then return i + 1
      val nxt = text.charAt(i + 1).toInt
      if nxt == '['.toInt then
        var j = i + 2
        while j < len && text.charAt(j) >= 0x30 && text.charAt(j) <= 0x3f do j += 1
        while j < len && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2f do j += 1
        if j < len && text.charAt(j) >= 0x40 && text.charAt(j) <= 0x7e then j + 1
        else i + 1
      else if nxt == ']'.toInt then
        val termEnd = oscScanner.findEndInString(text, len, i + 2)
        if termEnd > 0 then termEnd else i + 1
      else if nxt == 'P'.toInt || nxt == 'X'.toInt || nxt == '^'.toInt || nxt == '_'.toInt then
        val termEnd = stScanner.findEndInString(text, len, i + 2)
        if termEnd > 0 then termEnd else i + 1
      else if nxt >= 0x20 && nxt <= 0x2f then
        var j = i + 1
        while j < len && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2f do j += 1
        if j < len && text.charAt(j) >= 0x30 && text.charAt(j) <= 0x7e then j + 1
        else i + 1
      else if nxt >= 0x30 && nxt <= 0x7e then
        i + 2
      else i + 1
    else if cp == 0x9b then
      var j = i + 1
      while j < len && text.charAt(j) >= 0x30 && text.charAt(j) <= 0x3f do j += 1
      while j < len && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2f do j += 1
      if j < len && text.charAt(j) >= 0x40 && text.charAt(j) <= 0x7e then j + 1
      else i + 1
    else if cp == 0x9d then
      val termEnd = oscScanner.findEndInString(text, len, i + 1)
      if termEnd > 0 then termEnd else i + 1
    else if cp == 0x90 || cp == 0x98 || cp == 0x9e || cp == 0x9f then
      val termEnd = stScanner.findEndInString(text, len, i + 1)
      if termEnd > 0 then termEnd else i + 1
    else i + 1

  private def skipAnsiSequenceInCps(
      cps: Array[Int],
      len: Int,
      i: Int,
      oscScanner: BoundedStringTermScanner,
      stScanner: BoundedStringTermScanner
  ): Int =
    val cp = cps(i)
    if cp == 0x1b then
      if i + 1 >= len then return i + 1
      val nxt = cps(i + 1)
      if nxt == '['.toInt then
        var j = i + 2
        while j < len && cps(j) >= 0x30 && cps(j) <= 0x3f do j += 1
        while j < len && cps(j) >= 0x20 && cps(j) <= 0x2f do j += 1
        if j < len && cps(j) >= 0x40 && cps(j) <= 0x7e then j + 1
        else i + 1
      else if nxt == ']'.toInt then
        val termEnd = oscScanner.findEndInCps(cps, len, i + 2)
        if termEnd > 0 then termEnd else i + 1
      else if nxt == 'P'.toInt || nxt == 'X'.toInt || nxt == '^'.toInt || nxt == '_'.toInt then
        val termEnd = stScanner.findEndInCps(cps, len, i + 2)
        if termEnd > 0 then termEnd else i + 1
      else if nxt >= 0x20 && nxt <= 0x2f then
        var j = i + 1
        while j < len && cps(j) >= 0x20 && cps(j) <= 0x2f do j += 1
        if j < len && cps(j) >= 0x30 && cps(j) <= 0x7e then j + 1
        else i + 1
      else if nxt >= 0x30 && nxt <= 0x7e then
        i + 2
      else i + 1
    else if cp == 0x9b then
      var j = i + 1
      while j < len && cps(j) >= 0x30 && cps(j) <= 0x3f do j += 1
      while j < len && cps(j) >= 0x20 && cps(j) <= 0x2f do j += 1
      if j < len && cps(j) >= 0x40 && cps(j) <= 0x7e then j + 1
      else i + 1
    else if cp == 0x9d then
      val termEnd = oscScanner.findEndInCps(cps, len, i + 1)
      if termEnd > 0 then termEnd else i + 1
    else if cp == 0x90 || cp == 0x98 || cp == 0x9e || cp == 0x9f then
      val termEnd = stScanner.findEndInCps(cps, len, i + 1)
      if termEnd > 0 then termEnd else i + 1
    else i + 1

  // ---------------------------------------------------------------------------
  // Multi-pass mapped escape decoding & control-stripped views
  // ---------------------------------------------------------------------------

  private def toInitialMappedView(text: String): MappedView =
    val len = text.length
    val cps = new mutable.ArrayBuilder.ofInt
    val starts = new mutable.ArrayBuilder.ofInt
    val ends = new mutable.ArrayBuilder.ofInt
    cps.sizeHint(len)
    starts.sizeHint(len)
    ends.sizeHint(len)
    var i = 0
    while i < len do
      val c = text.charAt(i)
      if Character.isHighSurrogate(c) && i + 1 < len && Character.isLowSurrogate(text.charAt(i + 1)) then
        cps += Character.toCodePoint(c, text.charAt(i + 1))
        starts += i
        ends += (i + 2)
        i += 2
      else
        cps += c.toInt
        starts += i
        ends += (i + 1)
        i += 1
    MappedView(cps.result(), starts.result(), ends.result())

  private def buildMappedViews(text: String): (Vector[MappedView], Boolean) =
    val initial = toInitialMappedView(text)
    if text.indexOf('\\') < 0 && text.indexOf('%') < 0 then
      (Vector(initial), false)
    else
      val views = mutable.ArrayBuffer[MappedView](initial)
      var current = initial
      var pass = 0
      while pass < MaxDecodePasses do
        if !hasDecodableEscape(current.cps) then return (views.toVector, false)
        val (next, changed) = decodeOneMappedPass(current)
        if !changed || java.util.Arrays.equals(next.cps, current.cps) then
          return (views.toVector, false)
        views += next
        current = next
        pass += 1
      if hasDecodableEscape(current.cps) then
        val (probe, probeChanged) = decodeOneMappedPass(current)
        if probeChanged && !java.util.Arrays.equals(probe.cps, current.cps) then
          return (views.toVector, true)
      (views.toVector, false)

  private def appendControlStrippedViews(views: Vector[MappedView]): Vector[MappedView] =
    val out = mutable.ArrayBuffer[MappedView]()
    out.sizeHint(views.length * 3)
    var idx = 0
    while idx < views.length do
      val v = views(idx)
      out += v
      val hasAnsi = hasAnsiIntroducer(v.cps)
      var ansiView: MappedView | Null = null
      if hasAnsi then
        val av = buildAnsiOnlyStrippedView(v)
        if !java.util.Arrays.equals(av.cps, v.cps) then
          out += av
          ansiView = av
      if hasStrippableSpliceChar(v.cps) then
        val cv = buildControlStrippedView(v)
        if !java.util.Arrays.equals(cv.cps, v.cps) &&
          (ansiView == null || !java.util.Arrays.equals(cv.cps, ansiView.cps))
        then out += cv
        if hasAnsi then
          val bv = buildBareControlStrippedView(v)
          if !java.util.Arrays.equals(bv.cps, v.cps) &&
            !java.util.Arrays.equals(bv.cps, cv.cps) &&
            (ansiView == null || !java.util.Arrays.equals(bv.cps, ansiView.cps))
          then out += bv
          val rawCtrl = buildSingleCharControlStrippedView(v)
          if !java.util.Arrays.equals(rawCtrl.cps, v.cps) &&
            !java.util.Arrays.equals(rawCtrl.cps, cv.cps) &&
            !java.util.Arrays.equals(rawCtrl.cps, bv.cps) &&
            (ansiView == null || !java.util.Arrays.equals(rawCtrl.cps, ansiView.cps))
          then out += rawCtrl
      idx += 1
    out.toVector

  private def hasAnsiIntroducer(cps: Array[Int]): Boolean =
    var i = 0
    val len = cps.length
    while i < len do
      if isAnsiIntroducerCode(cps(i)) then return true
      i += 1
    false

  private def hasStrippableSpliceChar(cps: Array[Int]): Boolean =
    var i = 0
    val len = cps.length
    while i < len do
      val cp = cps(i)
      if isStrippableControlCode(cp) || isLoneSurrogateCode(cp) then return true
      i += 1
    false

  private def buildAnsiOnlyStrippedView(view: MappedView): MappedView =
    val cps = view.cps
    val os = view.origStarts
    val oe = view.origEnds
    val len = cps.length
    val outCps = new mutable.ArrayBuilder.ofInt
    val outStarts = new mutable.ArrayBuilder.ofInt
    val outEnds = new mutable.ArrayBuilder.ofInt
    outCps.sizeHint(len)
    outStarts.sizeHint(len)
    outEnds.sizeHint(len)

    val oscScanner = new BoundedStringTermScanner(allowBel = true)
    val stScanner = new BoundedStringTermScanner(allowBel = false)
    var i = 0
    while i < len do
      val cp = cps(i)
      if isAnsiIntroducerCode(cp) then
        val nextIdx = skipAnsiSequenceInCps(cps, len, i, oscScanner, stScanner)
        i = if nextIdx > i then nextIdx else i + 1
      else
        outCps += cp
        outStarts += os(i)
        outEnds += oe(i)
        i += 1
    MappedView(outCps.result(), outStarts.result(), outEnds.result())

  private def buildControlStrippedView(view: MappedView): MappedView =
    val cps = view.cps
    val os = view.origStarts
    val oe = view.origEnds
    val len = cps.length
    val outCps = new mutable.ArrayBuilder.ofInt
    val outStarts = new mutable.ArrayBuilder.ofInt
    val outEnds = new mutable.ArrayBuilder.ofInt
    outCps.sizeHint(len)
    outStarts.sizeHint(len)
    outEnds.sizeHint(len)

    val oscScanner = new BoundedStringTermScanner(allowBel = true)
    val stScanner = new BoundedStringTermScanner(allowBel = false)
    var i = 0
    while i < len do
      val cp = cps(i)
      if isLoneSurrogateCode(cp) then
        i += 1
      else if isAnsiIntroducerCode(cp) then
        val nextIdx = skipAnsiSequenceInCps(cps, len, i, oscScanner, stScanner)
        i = if nextIdx > i then nextIdx else i + 1
      else if cp == '\r'.toInt || cp == '\n'.toInt || cp == '\t'.toInt || cp == 0x2028 || cp == 0x2029 then
        outCps += ' '.toInt
        outStarts += os(i)
        outEnds += oe(i)
        i += 1
      else if isStrippableControlCode(cp) then
        i += 1
      else
        outCps += cp
        outStarts += os(i)
        outEnds += oe(i)
        i += 1
    MappedView(outCps.result(), outStarts.result(), outEnds.result())

  /** Strips CSI (`\u001b[...`, `\u009b...`), nF ESC (`\u001b` + `[0x20..0x2f]+` + `[0x30..0x7e]`),
    * 2-byte ESC sequences (`\u001b` + `[0x30..0x7e]`, covering `\u001b]`, `\u001bP`, `\u001bX`,
    * `\u001b^`, `\u001b_`, `\u001b\\`), lone surrogates, and C0/C1 controls WITHOUT swallowing
    * the body of OSC/DCS/SOS/PM/APC strings — so secrets spliced inside terminated string-control
    * sequences are exposed and redacted completely.
    */
  private def buildBareControlStrippedView(view: MappedView): MappedView =
    val cps = view.cps
    val os = view.origStarts
    val oe = view.origEnds
    val len = cps.length
    val outCps = new mutable.ArrayBuilder.ofInt
    val outStarts = new mutable.ArrayBuilder.ofInt
    val outEnds = new mutable.ArrayBuilder.ofInt
    outCps.sizeHint(len)
    outStarts.sizeHint(len)
    outEnds.sizeHint(len)

    var i = 0
    while i < len do
      val cp = cps(i)
      if isLoneSurrogateCode(cp) then
        i += 1
      else if cp == 0x1b then
        if i + 1 >= len then i += 1
        else
          val nxt = cps(i + 1)
          if nxt == '['.toInt then
            var j = i + 2
            while j < len && cps(j) >= 0x30 && cps(j) <= 0x3f do j += 1
            while j < len && cps(j) >= 0x20 && cps(j) <= 0x2f do j += 1
            if j < len && cps(j) >= 0x40 && cps(j) <= 0x7e then i = j + 1
            else i += 1
          else if nxt >= 0x20 && nxt <= 0x2f then
            var j = i + 1
            while j < len && cps(j) >= 0x20 && cps(j) <= 0x2f do j += 1
            if j < len && cps(j) >= 0x30 && cps(j) <= 0x7e then i = j + 1
            else i += 1
          else if nxt >= 0x30 && nxt <= 0x7e then
            i += 2
          else i += 1
      else if cp == 0x9b then
        var j = i + 1
        while j < len && cps(j) >= 0x30 && cps(j) <= 0x3f do j += 1
        while j < len && cps(j) >= 0x20 && cps(j) <= 0x2f do j += 1
        if j < len && cps(j) >= 0x40 && cps(j) <= 0x7e then i = j + 1
        else i += 1
      else if isStrippableControlCode(cp) then
        i += 1
      else if cp == '\r'.toInt || cp == '\n'.toInt || cp == '\t'.toInt || cp == 0x2028 || cp == 0x2029 then
        outCps += ' '.toInt
        outStarts += os(i)
        outEnds += oe(i)
        i += 1
      else
        outCps += cp
        outStarts += os(i)
        outEnds += oe(i)
        i += 1
    MappedView(outCps.result(), outStarts.result(), outEnds.result())

  /** Strips only single C0/C1 control codepoints and lone surrogates (catching lone `\u001b`
    * splices immediately before ASCII letters such as `s\u001bk_test_*`).
    */
  private def buildSingleCharControlStrippedView(view: MappedView): MappedView =
    val cps = view.cps
    val os = view.origStarts
    val oe = view.origEnds
    val len = cps.length
    val outCps = new mutable.ArrayBuilder.ofInt
    val outStarts = new mutable.ArrayBuilder.ofInt
    val outEnds = new mutable.ArrayBuilder.ofInt
    outCps.sizeHint(len)
    outStarts.sizeHint(len)
    outEnds.sizeHint(len)

    var i = 0
    while i < len do
      val cp = cps(i)
      if isLoneSurrogateCode(cp) || isStrippableControlCode(cp) then
        i += 1
      else if cp == '\r'.toInt || cp == '\n'.toInt || cp == '\t'.toInt || cp == 0x2028 || cp == 0x2029 then
        outCps += ' '.toInt
        outStarts += os(i)
        outEnds += oe(i)
        i += 1
      else
        outCps += cp
        outStarts += os(i)
        outEnds += oe(i)
        i += 1
    MappedView(outCps.result(), outStarts.result(), outEnds.result())

  private def isValidPercentAt(cps: Array[Int], i: Int): Boolean =
    i + 2 < cps.length && cps(i) == '%'.toInt && isHexCode(cps(i + 1)) && isHexCode(cps(i + 2))

  private def isNHexAt(cps: Array[Int], start: Int, count: Int): Boolean =
    if start + count > cps.length then false
    else
      var k = start
      val end = start + count
      while k < end do
        if !isHexCode(cps(k)) then return false
        k += 1
      true

  private def parseHexInt(cps: Array[Int], start: Int, count: Int): Int =
    var acc = 0
    var k = start
    val end = start + count
    while k < end do
      acc = (acc << 4) | hexValue(cps(k))
      k += 1
    acc

  private def parseBracedUnicode(cps: Array[Int], braceIdx: Int): Long =
    // Packs (closeBraceIdx << 32) | cp, or -1L if invalid.
    val len = cps.length
    if braceIdx >= len || cps(braceIdx) != '{'.toInt then return -1L
    var p = braceIdx + 1
    var sawZero = false
    while p < len && cps(p) == '0'.toInt do
      sawZero = true
      p += 1
    val sigStart = p
    var sigDigits = 0
    while p < len && sigDigits < 6 && isHexCode(cps(p)) do
      p += 1
      sigDigits += 1
    if (!sawZero && sigDigits == 0) || p >= len || cps(p) != '}'.toInt then return -1L
    val cp = if sigDigits == 0 then 0 else parseHexInt(cps, sigStart, sigDigits)
    if cp > 0x10ffff then -1L
    else (p.toLong << 32) | (cp.toLong & 0xffffffffL)

  private def parse8HexUnicode(cps: Array[Int], start: Int): Int =
    if !isNHexAt(cps, start, 8) then -1
    else
      // Avoid int overflow for >0x7FFFFFFF: high two hex digits must be 00, third must be 0 or 1.
      if cps(start) != '0'.toInt || cps(start + 1) != '0'.toInt then -1
      else
        val cp = parseHexInt(cps, start + 2, 6)
        if cp > 0x10ffff then -1 else cp

  private def isJsonControlEscapeChar(cp: Int): Boolean =
    cp == 'n'.toInt || cp == 'r'.toInt || cp == 't'.toInt || cp == 'b'.toInt || cp == 'f'.toInt

  private def jsonControlEscapeValue(cp: Int): Int = cp match
    case 'n' => '\n'.toInt
    case 'r' => '\r'.toInt
    case 't' => '\t'.toInt
    case 'b' => '\b'.toInt
    case 'f' => '\f'.toInt
    case _   => -1

  private def hasDecodableEscape(cps: Array[Int]): Boolean =
    val len = cps.length
    var i = 0
    while i < len do
      val cp = cps(i)
      if cp == '%'.toInt && isValidPercentAt(cps, i) then return true
      if cp == '\\'.toInt && i + 1 < len then
        val nxt = cps(i + 1)
        if nxt == '/'.toInt || nxt == '"'.toInt || nxt == '\''.toInt || isJsonControlEscapeChar(nxt) then
          return true
        if (nxt == 'x'.toInt || nxt == 'X'.toInt) && isNHexAt(cps, i + 2, 2) then
          return true
        if nxt == 'U'.toInt && parse8HexUnicode(cps, i + 2) >= 0 then
          return true
        if (nxt == 'u'.toInt || nxt == 'U'.toInt) &&
          (isNHexAt(cps, i + 2, 4) || parseBracedUnicode(cps, i + 2) >= 0L)
        then return true
        if nxt == '\\'.toInt && i + 2 < len then
          val n2 = cps(i + 2)
          if n2 == '/'.toInt || n2 == '"'.toInt || n2 == '\''.toInt || isJsonControlEscapeChar(n2) then
            return true
          if (n2 == 'x'.toInt || n2 == 'X'.toInt) && isNHexAt(cps, i + 3, 2) then
            return true
          if n2 == 'U'.toInt && parse8HexUnicode(cps, i + 3) >= 0 then
            return true
          if (n2 == 'u'.toInt || n2 == 'U'.toInt) &&
            (isNHexAt(cps, i + 3, 4) || parseBracedUnicode(cps, i + 3) >= 0L)
          then return true
      i += 1
    false

  private def decodeOneMappedPass(view: MappedView): (MappedView, Boolean) =
    val cps = view.cps
    val inStarts = view.origStarts
    val inEnds = view.origEnds
    val len = cps.length

    val outCps = new mutable.ArrayBuilder.ofInt
    val outStarts = new mutable.ArrayBuilder.ofInt
    val outEnds = new mutable.ArrayBuilder.ofInt
    outCps.sizeHint(len)
    outStarts.sizeHint(len)
    outEnds.sizeHint(len)

    var changed = false
    var i = 0
    while i < len do
      val ch = cps(i)
      var handled = false

      // 1. Double-escaped JSON / hex / Unicode / slash / quote / control escape (left-to-right pairs)
      if ch == '\\'.toInt && i + 2 < len && cps(i + 1) == '\\'.toInt then
        var bs = 2
        while i + bs < len && cps(i + bs) == '\\'.toInt do bs += 1
        val after = i + bs
        val isDoubleTarget =
          after < len && {
            val n2 = cps(after)
            n2 == '/'.toInt || n2 == '"'.toInt || n2 == '\''.toInt || isJsonControlEscapeChar(n2) ||
              ((n2 == 'x'.toInt || n2 == 'X'.toInt) && isNHexAt(cps, after + 1, 2)) ||
              (n2 == 'U'.toInt && parse8HexUnicode(cps, after + 1) >= 0) ||
              ((n2 == 'u'.toInt || n2 == 'U'.toInt) &&
                (isNHexAt(cps, after + 1, 4) || parseBracedUnicode(cps, after + 1) >= 0L))
          }
        if isDoubleTarget then
          val pairs = bs / 2
          var k = 0
          while k < pairs do
            val pIdx = i + (k * 2)
            outCps += '\\'.toInt
            outStarts += inStarts(pIdx)
            outEnds += inEnds(pIdx + 1)
            k += 1
          changed = true
          i += pairs * 2
          handled = true

      // 2. Braced Unicode escape \u{000...HEX}
      if !handled && ch == '\\'.toInt && i + 1 < len && (cps(i + 1) == 'u'.toInt || cps(i + 1) == 'U'.toInt) then
        val braced = parseBracedUnicode(cps, i + 2)
        if braced >= 0L then
          val closeBrace = (braced >>> 32).toInt
          val cp = (braced & 0xffffffffL).toInt
          val emitted = if cp > 0x10ffff || isLoneSurrogateCode(cp) then 0xfffd else cp
          outCps += emitted
          outStarts += inStarts(i)
          outEnds += inEnds(closeBrace)
          changed = true
          i = closeBrace + 1
          handled = true

      // 3a. 8-hex Unicode escape \UXXXXXXXX (decoded BEFORE 4-hex \uXXXX)
      if !handled && ch == '\\'.toInt && i + 1 < len && cps(i + 1) == 'U'.toInt then
        val cp8 = parse8HexUnicode(cps, i + 2)
        if cp8 >= 0 then
          val emitted = if isLoneSurrogateCode(cp8) then 0xfffd else cp8
          outCps += emitted
          outStarts += inStarts(i)
          outEnds += inEnds(i + 9)
          changed = true
          i += 10
          handled = true

      // 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
      if !handled && ch == '\\'.toInt && i + 1 < len &&
        (cps(i + 1) == 'u'.toInt || cps(i + 1) == 'U'.toInt) && isNHexAt(cps, i + 2, 4)
      then
        val codeUnit = parseHexInt(cps, i + 2, 4)
        if codeUnit >= 0xd800 && codeUnit <= 0xdbff &&
          i + 11 < len &&
          cps(i + 6) == '\\'.toInt &&
          (cps(i + 7) == 'u'.toInt || cps(i + 7) == 'U'.toInt) &&
          isNHexAt(cps, i + 8, 4)
        then
          val lowUnit = parseHexInt(cps, i + 8, 4)
          if lowUnit >= 0xdc00 && lowUnit <= 0xdfff then
            val combined = 0x10000 + ((codeUnit - 0xd800) << 10) + (lowUnit - 0xdc00)
            outCps += combined
            outStarts += inStarts(i)
            outEnds += inEnds(i + 11)
            changed = true
            i += 12
            handled = true
        if !handled then
          val emitted = if isLoneSurrogateCode(codeUnit) then 0xfffd else codeUnit
          outCps += emitted
          outStarts += inStarts(i)
          outEnds += inEnds(i + 5)
          changed = true
          i += 6
          handled = true

      // 4. 2-hex escape \xXX
      if !handled && ch == '\\'.toInt && i + 1 < len &&
        (cps(i + 1) == 'x'.toInt || cps(i + 1) == 'X'.toInt) && isNHexAt(cps, i + 2, 2)
      then
        val cp = parseHexInt(cps, i + 2, 2)
        outCps += cp
        outStarts += inStarts(i)
        outEnds += inEnds(i + 3)
        changed = true
        i += 4
        handled = true

      // 5. JSON escaped slash \/, quotes \" / \', and control escapes
      if !handled && ch == '\\'.toInt && i + 1 < len then
        val nxt = cps(i + 1)
        if nxt == '/'.toInt || nxt == '"'.toInt || nxt == '\''.toInt then
          outCps += nxt
          outStarts += inStarts(i)
          outEnds += inEnds(i + 1)
          changed = true
          i += 2
          handled = true
        else
          val mapped = jsonControlEscapeValue(nxt)
          if mapped >= 0 then
            outCps += mapped
            outStarts += inStarts(i)
            outEnds += inEnds(i + 1)
            changed = true
            i += 2
            handled = true

      // 6. Percent-encoding %XX (single ASCII byte or contiguous non-ASCII UTF-8 run)
      if !handled && ch == '%'.toInt && isValidPercentAt(cps, i) then
        val byteVal = (hexValue(cps(i + 1)) << 4) | hexValue(cps(i + 2))
        if byteVal < 0x80 then
          outCps += byteVal
          outStarts += inStarts(i)
          outEnds += inEnds(i + 2)
          changed = true
          i += 3
        else
          val runStart = i
          val baos = new java.io.ByteArrayOutputStream()
          var cont = true
          while i < len && cont && isValidPercentAt(cps, i) do
            val b = (hexValue(cps(i + 1)) << 4) | hexValue(cps(i + 2))
            if b < 0x80 then cont = false
            else
              baos.write(b)
              i += 3
          val decoded = decodeUtf8Replacing(baos.toByteArray)
          val spanS = inStarts(runStart)
          val spanE = inEnds(i - 1)
          var j = 0
          while j < decoded.length do
            val decCp = decoded.codePointAt(j)
            outCps += decCp
            outStarts += spanS
            outEnds += spanE
            j += Character.charCount(decCp)
          changed = true
        handled = true

      if !handled then
        outCps += ch
        outStarts += inStarts(i)
        outEnds += inEnds(i)
        i += 1

    (MappedView(outCps.result(), outStarts.result(), outEnds.result()), changed)

  // ---------------------------------------------------------------------------
  // Explicit secret expansion & scanning
  // ---------------------------------------------------------------------------

  private def expandExplicitSecrets(secrets: Seq[String]): Vector[Array[Int]] =
    if secrets == null || secrets.isEmpty then Vector.empty
    else
      val variants = mutable.LinkedHashSet.empty[String]
      def addVariant(candidate: String): Unit =
        if isSafeExplicitSecretVariant(candidate) then variants += candidate

      def expandOne(base: String): Unit =
        if isSafeExplicitSecretVariant(base) then
          addVariant(base)
          val jsonEsc = jsonEscapeContent(base)
          addVariant(jsonEsc)
          if jsonEsc.indexOf('/') >= 0 then addVariant(jsonEsc.replace("/", "\\/"))
          if base.indexOf('/') >= 0 then addVariant(base.replace("/", "\\/"))
          if !containsUnpairedSurrogate(base) then
            val utf8 = base.getBytes(StandardCharsets.UTF_8)
            val pctUpper = rfc3986EncodeBytes(utf8, uppercaseHex = true)
            val pctLower = rfc3986EncodeBytes(utf8, uppercaseHex = false)
            addVariant(pctUpper)
            addVariant(pctLower)
            addVariant(rfc3986EncodeBytes(pctUpper.getBytes(StandardCharsets.US_ASCII), uppercaseHex = true))

      for raw <- secrets if raw != null && raw.nonEmpty do
        expandOne(raw)
        val trimmed = raw.trim
        if trimmed != raw then expandOne(trimmed)
        val scrubbed = scrubControlChars(raw)
        if scrubbed != raw then expandOne(scrubbed)
        val scrubbedTrimmed = scrubbed.trim
        if scrubbedTrimmed != scrubbed then expandOne(scrubbedTrimmed)

      variants.toVector
        .sortBy(s => -s.length)
        .map(s => toInitialMappedView(s).cps)

  private def isSafeExplicitSecretVariant(candidate: String): Boolean =
    candidate != null &&
      candidate.length >= MinExplicitSecretLength &&
      !RedactedUpper.contains(candidate.toUpperCase(Locale.ROOT))

  private def collectExplicitSecretSpans(
      view: MappedView,
      expandedSecrets: Vector[Array[Int]],
      outSpans: mutable.ArrayBuffer[Span]
  ): Unit =
    if expandedSecrets.isEmpty then return
    val cps = view.cps
    val os = view.origStarts
    val oe = view.origEnds
    val sLen = cps.length
    var vIdx = 0
    while vIdx < expandedSecrets.length do
      val needle = expandedSecrets(vIdx)
      val nLen = needle.length
      if nLen > 0 && nLen <= sLen then
        var pos = 0
        val limit = sLen - nLen
        while pos <= limit do
          if matchesCodePointsAt(cps, pos, needle) then
            outSpans += Span(os(pos), oe(pos + nLen - 1))
            pos += nLen
          else pos += 1
      vIdx += 1

  private def matchesCodePointsAt(haystack: Array[Int], offset: Int, needle: Array[Int]): Boolean =
    var k = 0
    val nLen = needle.length
    while k < nLen do
      if haystack(offset + k) != needle(k) then return false
      k += 1
    true

  // ---------------------------------------------------------------------------
  // O(N) QuoteParityTracker + RFC 9110 Challenge Param Preservation
  // ---------------------------------------------------------------------------

  private final class QuoteParityTracker:
    private val parity: Array[Int] = new Array[Int](6) // 2 quote kinds * 3 raw_len buckets
    private var cursor: Int = 0

    private def slot(q: Int, rawLen: Int): Int =
      val kind = if q == '"'.toInt then 0 else 1
      val bucket = if rawLen <= 1 then 0 else if rawLen == 2 then 1 else 2
      kind * 3 + bucket

    private def resetLine(): Unit =
      var k = 0
      while k < 6 do
        parity(k) = 0
        k += 1

    def isOdd(q: Int, rawLen: Int): Boolean =
      if q != '"'.toInt && q != '\''.toInt then false
      else parity(slot(q, rawLen)) != 0

    def advanceTo(view: MappedView, target: Int): Unit =
      val cps = view.cps
      val os = view.origStarts
      val oe = view.origEnds
      val len = cps.length
      val limit = math.min(target, len)

      while cursor < limit do
        val ch = cps(cursor)
        if (ch == '\r'.toInt || ch == '\n'.toInt) && (oe(cursor) - os(cursor)) == 1 then
          resetLine()
          cursor += 1
        else if ch == '\\'.toInt then
          var bs = 0
          while cursor + bs < limit && cps(cursor + bs) == '\\'.toInt do bs += 1
          if cursor + bs < limit && (cps(cursor + bs) == '"'.toInt || cps(cursor + bs) == '\''.toInt) then
            val qIdx = cursor + bs
            val q = cps(qIdx)
            val rawLen =
              if (bs & 1) == 1 then oe(qIdx) - os(qIdx - 1)
              else oe(qIdx) - os(qIdx)
            val idx = slot(q, rawLen)
            parity(idx) ^= 1
            cursor = qIdx + 1
          else
            cursor += bs
        else
          if ch == '"'.toInt || ch == '\''.toInt then
            val rawLen = oe(cursor) - os(cursor)
            val isContraction =
              ch == '\''.toInt && rawLen == 1 && cursor > 0 && cursor + 1 < len &&
                isAsciiAlpha(cps(cursor - 1)) && isAsciiAlpha(cps(cursor + 1))
            val isPluralPossessive =
              ch == '\''.toInt && rawLen == 1 && parity(slot(ch, rawLen)) == 0 &&
                cursor >= 2 &&
                (cps(cursor - 1) == 's'.toInt || cps(cursor - 1) == 'S'.toInt) &&
                isAsciiAlpha(cps(cursor - 2)) &&
                (cursor + 1 >= len || !isAsciiAlnum(cps(cursor + 1)))
            if !isContraction && !isPluralPossessive then
              val idx = slot(ch, rawLen)
              parity(idx) ^= 1
          cursor += 1

  private def isChallengeStructuralClose(cp: Int): Boolean =
    cp == '}'.toInt || cp == ']'.toInt || cp == ','.toInt || cp == ':'.toInt ||
      cp == ')'.toInt || cp == ';'.toInt || cp == '>'.toInt

  /** Returns `valStart` (>= 0) if `tokEnd` opens a genuine bounded RFC 9110 challenge value quote
    * matching parity and escape depth; returns `-1` otherwise (e.g. closing outer JSON/XML quote
    * after a single-`=` Base64 token such as `{"Authorization":"Basic realm="}`).
    */
  private def matchingChallengeQuoteAfterOpen(
      view: MappedView,
      parity: QuoteParityTracker,
      tokEnd: Int
  ): Int =
    val cps = view.cps
    val os = view.origStarts
    val oe = view.origEnds
    val len = cps.length
    if tokEnd >= len then return -1

    val first = cps(tokEnd)

    // Case 1: direct quote at tokEnd (raw '"'/'\'' or decoded quote from escaped pass)
    if first == '"'.toInt || first == '\''.toInt then
      val q = first
      val innerRawLen = oe(tokEnd) - os(tokEnd)
      if parity.isOdd(q, innerRawLen) then return -1
      val valStart = tokEnd + 1
      if valStart >= len || isChallengeStructuralClose(cps(valStart)) then return -1
      val scanLimit = math.min(len, valStart + MaxChallengeParamValueLen)
      var p = valStart
      var hasNonWs = false
      var firstNonWs = 0
      var lastNonWs = 0
      while p < scanLimit do
        val c = cps(p)
        if c == '\r'.toInt || c == '\n'.toInt || c == 0 then return -1
        if c == '\\'.toInt then
          if p + 1 >= scanLimit then return -1
          val escCh = cps(p + 1)
          if escCh == '\r'.toInt || escCh == '\n'.toInt || escCh == 0 then return -1
          if escCh == q && innerRawLen >= 2 && (oe(p) - os(p)) > 1 && (oe(p + 1) - os(p + 1)) == innerRawLen then
            // Backslash came from a decoded escaped '\\' pair in a prior pass, not an escape of this closing quote.
            hasNonWs = true
            if firstNonWs == 0 then firstNonWs = '\\'.toInt
            lastNonWs = '\\'.toInt
            p += 1
          else
            hasNonWs = true
            if firstNonWs == 0 then firstNonWs = '\\'.toInt
            lastNonWs = if isAsciiSpace(escCh) then '\\'.toInt else escCh
            p += 2
        else if c == q then
          val closeRawLen = oe(p) - os(p)
          val sameLevelClose =
            closeRawLen == innerRawLen ||
              (innerRawLen >= 2 && closeRawLen > innerRawLen && ((closeRawLen - innerRawLen) & 1) == 0)
          if sameLevelClose then
            if !hasNonWs || isChallengeStructuralClose(firstNonWs) || lastNonWs == '='.toInt then
              return -1
            return valStart
          else return -1
        else
          if !isAsciiSpace(c) then
            hasNonWs = true
            if firstNonWs == 0 then firstNonWs = c
            lastNonWs = c
          p += 1
      return -1

    // Case 2: backslash-escaped quote at tokEnd (e.g. \"Paymos\" in raw JSON logs)
    if first == '\\'.toInt then
      var bs = 0
      while tokEnd + bs < len && cps(tokEnd + bs) == '\\'.toInt do bs += 1
      if (bs & 1) == 0 || tokEnd + bs >= len then return -1
      val qIdx = tokEnd + bs
      val q = cps(qIdx)
      if q != '"'.toInt && q != '\''.toInt then return -1
      val singleEscRawLen = oe(qIdx) - os(qIdx - 1)
      val fullOpenRawLen = oe(qIdx) - os(tokEnd)
      val parityRawLen = if bs == 1 then singleEscRawLen else fullOpenRawLen
      if parity.isOdd(q, parityRawLen) then return -1
      val valStart = qIdx + 1
      if valStart >= len || isChallengeStructuralClose(cps(valStart)) then return -1
      val scanLimit = math.min(len, valStart + MaxChallengeParamValueLen)
      var p = valStart
      var hasNonWs = false
      var firstNonWs = 0
      var lastNonWs = 0
      while p < scanLimit do
        val c = cps(p)
        if c == '\r'.toInt || c == '\n'.toInt || c == 0 || c == q then return -1
        if c == '\\'.toInt then
          var cBs = 0
          while p + cBs < len && cps(p + cBs) == '\\'.toInt do cBs += 1
          if p + cBs < len && cps(p + cBs) == q then
            if (cBs & 1) == 0 then return -1
            val candSingleEscRawLen = oe(p + cBs) - os(p + cBs - 1)
            val candFullRawLen = oe(p + cBs) - os(p)
            if bs == 1 && cBs >= 1 && candSingleEscRawLen == singleEscRawLen then
              if cBs > 1 then
                hasNonWs = true
                if firstNonWs == 0 then firstNonWs = '\\'.toInt
                lastNonWs = '\\'.toInt
              if !hasNonWs || isChallengeStructuralClose(firstNonWs) || lastNonWs == '='.toInt then
                return -1
              return valStart
            if cBs == bs && candFullRawLen == fullOpenRawLen then
              if !hasNonWs || isChallengeStructuralClose(firstNonWs) || lastNonWs == '='.toInt then
                return -1
              return valStart
            if cBs < bs then return -1
            hasNonWs = true
            if firstNonWs == 0 then firstNonWs = '\\'.toInt
            lastNonWs = q
            p += cBs + 1
          else
            hasNonWs = true
            if firstNonWs == 0 then firstNonWs = '\\'.toInt
            if (cBs & 1) == 1 && p + cBs < len then
              val escCh = cps(p + cBs)
              if escCh == '\r'.toInt || escCh == '\n'.toInt || escCh == 0 then return -1
              lastNonWs = if isAsciiSpace(escCh) then '\\'.toInt else escCh
              p += cBs + 1
            else
              lastNonWs = '\\'.toInt
              p += cBs
        else
          if !isAsciiSpace(c) then
            hasNonWs = true
            if firstNonWs == 0 then firstNonWs = c
            lastNonWs = c
          p += 1
      return -1

    -1

  private def isChallengeParamName(cps: Array[Int], start: Int, end: Int): Boolean =
    val n = end - start
    if n <= 0 || n > MaxChallengeParamLen then false
    else
      val sb = new java.lang.StringBuilder(n)
      var k = start
      while k < end do
        val c = cps(k)
        if c >= 'A'.toInt && c <= 'Z'.toInt then sb.append((c + 32).toChar)
        else if (c >= 'a'.toInt && c <= 'z'.toInt) || c == '_'.toInt then sb.append(c.toChar)
        else return false
        k += 1
      ChallengeParamNames.contains(sb.toString)

  // ---------------------------------------------------------------------------
  // O(N) Auth-scheme scanner (HMAC-SHA256, Bearer, Basic, Token)
  // ---------------------------------------------------------------------------

  private def matchAuthSchemeAt(cps: Array[Int], offset: Int): (AuthSchemeKind, Int) | Null =
    val c0 = cps(offset)
    if c0 == 'b'.toInt || c0 == 'B'.toInt then
      if startsWithAsciiCiCps(cps, offset, "bearer") then (AuthSchemeKind.Bearer, 6)
      else if startsWithAsciiCiCps(cps, offset, "basic") then (AuthSchemeKind.Basic, 5)
      else null
    else if c0 == 't'.toInt || c0 == 'T'.toInt then
      if startsWithAsciiCiCps(cps, offset, "token") then (AuthSchemeKind.Token, 5)
      else null
    else if c0 == 'h'.toInt || c0 == 'H'.toInt then
      if startsWithAsciiCiCps(cps, offset, "hmac-sha256") then (AuthSchemeKind.Hmac, 11)
      else null
    else null

  private def isAdjacentAuthScheme(cps: Array[Int], pos: Int): Boolean =
    val matched = matchAuthSchemeAt(cps, pos)
    if matched == null then false
    else
      val after = pos + matched._2
      if after >= cps.length then true
      else
        val ch = cps(after)
        isAuthSeparator(ch) || ch == ':'.toInt || !isAuthTokenChar(ch)

  private def collectAuthSchemeSpans(
      view: MappedView,
      outSpans: mutable.ArrayBuffer[Span]
  ): Unit =
    val cps = view.cps
    val os = view.origStarts
    val oe = view.origEnds
    val len = cps.length
    var i = 0

    val quoteParity = new QuoteParityTracker

    // Watermark cache over maximal contiguous unquoted token runs guarantees strict O(N)
    // even on adversarial inputs like ("Basic+foo!+" * N) + '="' or ("Basic+foo+" * N) + "!".
    var hasCachedRun = false
    var cachedRunStart = 0
    var cachedRunEnd = 0
    var cachedCoreEnd = 0
    var cachedBasicScanned = false
    var cachedBasicHasBad = false
    var cachedBasicLastBad = 0
    var cachedBasicCheckedFrom = 0

    while i < len do
      if i > 0 && os(i) == oe(i - 1) && (isAsciiAlnum(cps(i - 1)) || cps(i - 1) == '_'.toInt) then
        i += 1
      else
        val matched = matchAuthSchemeAt(cps, i)
        if matched == null then
          i += 1
        else
          val (scheme, schemeLen) = matched
          val wsStart = i + schemeLen
          var wsEnd = wsStart
          while wsEnd < len && isAuthSeparator(cps(wsEnd)) do wsEnd += 1
          if wsEnd < len && cps(wsEnd) == ':'.toInt then
            wsEnd += 1
            while wsEnd < len && isAuthSeparator(cps(wsEnd)) do wsEnd += 1

          if wsEnd == wsStart || wsEnd >= len then
            i = math.max(wsEnd, i + 1)
          else
            var quoteChar = 0
            var tokStart = wsEnd
            if cps(tokStart) == '"'.toInt || cps(tokStart) == '\''.toInt then
              quoteChar = cps(tokStart)
              tokStart += 1

            if tokStart >= len then
              i = wsEnd + 1
            else if isAdjacentAuthScheme(cps, tokStart) then
              i = tokStart
            else
              var tokEnd = tokStart
              var coreEnd = tokStart
              if quoteChar == 0 && hasCachedRun && cachedRunStart <= tokStart && tokStart < cachedRunEnd then
                tokEnd = cachedRunEnd
                coreEnd = cachedCoreEnd
              else
                var stopTok = false
                while tokEnd < len && !stopTok do
                  if quoteChar != 0 && cps(tokEnd) == quoteChar then stopTok = true
                  else if startsWithRedactedCps(cps, tokEnd) then tokEnd += Redacted.length
                  else if isAuthTokenChar(cps(tokEnd)) then tokEnd += 1
                  else if cps(tokEnd) == '\\'.toInt && tokEnd + 1 < len && cps(tokEnd + 1) == '/'.toInt then
                    tokEnd += 2
                  else stopTok = true

                coreEnd = tokEnd
                val trailingDotBoundary =
                  quoteChar != 0 || tokEnd == len || !isAuthTokenChar(cps(tokEnd))
                if trailingDotBoundary then
                  while coreEnd > tokStart && cps(coreEnd - 1) == '.'.toInt do coreEnd -= 1

                if quoteChar == 0 then
                  hasCachedRun = true
                  cachedRunStart = tokStart
                  cachedRunEnd = tokEnd
                  cachedCoreEnd = coreEnd
                  cachedBasicScanned = false
                  cachedBasicHasBad = false
                  cachedBasicLastBad = 0
                  cachedBasicCheckedFrom = coreEnd

              var advanced = false
              if coreEnd > tokStart then
                // O(1) RFC 9110 challenge param preservation using line-scoped quote parity
                if quoteChar == 0 &&
                  coreEnd > tokStart + 1 &&
                  (coreEnd - 1 - tokStart) <= MaxChallengeParamLen &&
                  cps(coreEnd - 1) == '='.toInt &&
                  tokEnd < len &&
                  (cps(tokEnd) == '"'.toInt || cps(tokEnd) == '\''.toInt || cps(tokEnd) == '\\'.toInt) &&
                  isChallengeParamName(cps, tokStart, coreEnd - 1)
                then
                  quoteParity.advanceTo(view, i)
                  val afterOpen = matchingChallengeQuoteAfterOpen(view, quoteParity, tokEnd)
                  if afterOpen >= 0 then
                    i = afterOpen
                    advanced = true

                if !advanced then
                  var shouldRedact = false
                  scheme match
                    case AuthSchemeKind.Basic =>
                      var rejectedBasic = false
                      if quoteChar == 0 then
                        if !cachedBasicScanned then
                          cachedBasicScanned = true
                          cachedBasicHasBad = false
                          var idx = coreEnd - 1
                          while idx >= tokStart && !cachedBasicHasBad do
                            if !isBasicTokenChar(cps(idx)) then
                              cachedBasicHasBad = true
                              cachedBasicLastBad = idx
                            idx -= 1
                          cachedBasicCheckedFrom =
                            if cachedBasicHasBad then cachedBasicLastBad else tokStart
                        else if !cachedBasicHasBad && tokStart < cachedBasicCheckedFrom then
                          var idx = cachedBasicCheckedFrom - 1
                          while idx >= tokStart && !cachedBasicHasBad do
                            if !isBasicTokenChar(cps(idx)) then
                              cachedBasicHasBad = true
                              cachedBasicLastBad = idx
                            idx -= 1
                          cachedBasicCheckedFrom = tokStart

                        if cachedBasicHasBad && cachedBasicLastBad >= tokStart then
                          rejectedBasic = true

                      if !rejectedBasic then
                        shouldRedact = looksLikeBasicToken(cps, tokStart, coreEnd)

                    case AuthSchemeKind.Hmac =>
                      if !isRedactedPlaceholderRange(cps, tokStart, coreEnd) &&
                        !isAuthProseWord(cps, tokStart, coreEnd)
                      then
                        var hasColon = false
                        var k = tokStart
                        while k < coreEnd && !hasColon do
                          if cps(k) == ':'.toInt then hasColon = true
                          k += 1
                        shouldRedact = hasColon || (coreEnd - tokStart) >= 6

                    case AuthSchemeKind.Bearer | AuthSchemeKind.Token =>
                      shouldRedact = looksLikeBearerToken(cps, tokStart, coreEnd)

                  if shouldRedact then
                    outSpans += Span(os(tokStart), oe(coreEnd - 1))
                    i =
                      if quoteChar != 0 && tokEnd < len && cps(tokEnd) == quoteChar then tokEnd + 1
                      else tokEnd
                    advanced = true

              if !advanced then
                // On rejected runs (including rejected quoted runs), NEVER jump past tokEnd.
                i = if quoteChar != 0 then tokStart else math.max(wsEnd, i + 1)

  private def isRedactedPlaceholderRange(cps: Array[Int], start: Int, end: Int): Boolean =
    val n = end - start
    if n == Redacted.length then startsWithRedactedCps(cps, start)
    else if n == Redacted.length + 1 then
      startsWithRedactedCps(cps, start) && cps(start + Redacted.length) == '.'.toInt
    else false

  private def isAuthProseWord(cps: Array[Int], start: Int, end: Int): Boolean =
    val n = end - start
    if n <= 0 || n > 32 then false
    else
      var allLower = true
      var allUpper = true
      var isTitle = true
      val sb = new java.lang.StringBuilder(n)
      var k = start
      while k < end do
        val c = cps(k)
        val lower = c >= 'a'.toInt && c <= 'z'.toInt
        val upper = c >= 'A'.toInt && c <= 'Z'.toInt
        if !lower && !upper then return false
        if upper then
          allLower = false
          if k > start then isTitle = false
          sb.append((c + 32).toChar)
        else
          allUpper = false
          if k == start then isTitle = false
          sb.append(c.toChar)
        k += 1
      (allLower || allUpper || isTitle) && AuthProseStopwords.contains(sb.toString)

  private def looksLikeBearerToken(cps: Array[Int], start: Int, end: Int): Boolean =
    val n = end - start
    if n < 4 || isRedactedPlaceholderRange(cps, start, end) || isAuthProseWord(cps, start, end) then
      false
    else if n >= 6 then true
    else
      var k = start
      while k < end do
        val c = cps(k)
        if !(c >= 'a'.toInt && c <= 'z'.toInt) then return true
        k += 1
      false

  private def looksLikeBasicToken(cps: Array[Int], start: Int, end: Int): Boolean =
    val n = end - start
    if n < 4 || isRedactedPlaceholderRange(cps, start, end) || isAuthProseWord(cps, start, end) then
      false
    else
      var hasUpper = false
      var hasLower = false
      var hasSpecial = false
      var k = start
      while k < end do
        val c = cps(k)
        if c >= 'A'.toInt && c <= 'Z'.toInt then hasUpper = true
        else if c >= 'a'.toInt && c <= 'z'.toInt then hasLower = true
        else if (c >= '0'.toInt && c <= '9'.toInt) ||
          c == '+'.toInt || c == '/'.toInt || c == '='.toInt ||
          c == ':'.toInt || c == '-'.toInt || c == '_'.toInt
        then hasSpecial = true
        else return false
        k += 1
      if n >= 8 then true
      else (hasUpper && hasLower) || hasSpecial

  // ---------------------------------------------------------------------------
  // O(N) v1=<hex> webhook signature scanner
  // ---------------------------------------------------------------------------

  private def collectV1HexSpans(
      view: MappedView,
      outSpans: mutable.ArrayBuffer[Span]
  ): Unit =
    val cps = view.cps
    val os = view.origStarts
    val oe = view.origEnds
    val len = cps.length
    if len < 19 then return

    var i = 0
    while i <= len - 3 do
      val c0 = cps(i)
      if (c0 != 'v'.toInt && c0 != 'V'.toInt) || cps(i + 1) != '1'.toInt then
        i += 1
      else if i > 0 && os(i) == oe(i - 1) && isAsciiAlnum(cps(i - 1)) then
        // '_' is NOT alnum, so webhook_v1=<64-hex> IS matched; stripped ANSI/control gaps also break.
        i += 2
      else
        var p = i + 2
        if i > 0 && (cps(i - 1) == '"'.toInt || cps(i - 1) == '\''.toInt) && p < len && cps(p) == cps(i - 1) then
          p += 1
        while p < len && isV1Whitespace(cps(p)) do p += 1
        if p >= len || (cps(p) != '='.toInt && cps(p) != ':'.toInt) then
          i += 2
        else
          p += 1
          while p < len && isV1Whitespace(cps(p)) do p += 1
          var quoteChar = 0
          if p < len && (cps(p) == '"'.toInt || cps(p) == '\''.toInt) then
            quoteChar = cps(p)
            p += 1
          val hexStart = p
          while p < len && isHexCode(cps(p)) do p += 1
          val hexLen = p - hexStart
          val rightOk =
            p == len || (quoteChar != 0 && cps(p) == quoteChar) || !isAsciiAlnum(cps(p))
          if hexLen >= 64 || (hexLen >= 16 && rightOk) then
            outSpans += Span(os(hexStart), oe(p - 1))
            i = if quoteChar != 0 && p < len && cps(p) == quoteChar then p + 1 else p
          else
            i = if quoteChar != 0 then hexStart else math.max(p, i + 2)

  // ---------------------------------------------------------------------------
  // O(N) Paymos credential prefix scanner
  // ---------------------------------------------------------------------------

  private def matchCredentialPrefixAt(cps: Array[Int], offset: Int): Int =
    val c0 = cps(offset)
    if c0 == 'p'.toInt || c0 == 'P'.toInt then
      if startsWithAsciiCiCps(cps, offset, "pk_live_") then 8
      else if startsWithAsciiCiCps(cps, offset, "pk_test_") then 8
      else 0
    else if c0 == 'r'.toInt || c0 == 'R'.toInt then
      if startsWithAsciiCiCps(cps, offset, "rk_live_") then 8
      else if startsWithAsciiCiCps(cps, offset, "rk_test_") then 8
      else if startsWithAsciiCiCps(cps, offset, "rs_live_") then 8
      else if startsWithAsciiCiCps(cps, offset, "rs_test_") then 8
      else 0
    else if c0 == 's'.toInt || c0 == 'S'.toInt then
      if startsWithAsciiCiCps(cps, offset, "sk_live_") then 8
      else if startsWithAsciiCiCps(cps, offset, "sk_test_") then 8
      else 0
    else if c0 == 'w'.toInt || c0 == 'W'.toInt then
      if startsWithAsciiCiCps(cps, offset, "whsec_") then 6
      else if startsWithAsciiCiCps(cps, offset, "wgt_") then 4
      else 0
    else 0

  private def collectCredentialPrefixSpans(
      view: MappedView,
      outSpans: mutable.ArrayBuffer[Span]
  ): Unit =
    val cps = view.cps
    val os = view.origStarts
    val oe = view.origEnds
    val len = cps.length
    if len < 5 then return

    var i = 0
    while i < len do
      if i > 0 && os(i) == oe(i - 1) && isAsciiAlnum(cps(i - 1)) then
        i += 1
      else
        val prefixLen = matchCredentialPrefixAt(cps, i)
        if prefixLen == 0 then
          i += 1
        else
          val bodyStart = i + prefixLen
          var bodyEnd = bodyStart
          var stopBody = false
          while bodyEnd < len && !stopBody do
            val ch = cps(bodyEnd)
            if ch == '%'.toInt then
              if isValidPercentAt(cps, bodyEnd) then
                val decodedByte = (hexValue(cps(bodyEnd + 1)) << 4) | hexValue(cps(bodyEnd + 2))
                if decodedByte <= 0x20 || decodedByte == 0x7f ||
                  (decodedByte < 0x80 && isCredentialDelimiter(decodedByte))
                then stopBody = true
                else bodyEnd += 3
              else bodyEnd += 1
            else if isCredentialBodyChar(ch) then bodyEnd += 1
            else if ch == '\\'.toInt && bodyEnd + 1 < len && cps(bodyEnd + 1) == '/'.toInt then
              bodyEnd += 2
            else stopBody = true

          var coreEnd = bodyEnd
          if bodyEnd > bodyStart && (bodyEnd == len || isAsciiSpace(cps(bodyEnd))) then
            var trimmed = coreEnd
            while trimmed > bodyStart && cps(trimmed - 1) == '.'.toInt do trimmed -= 1
            if trimmed > bodyStart then coreEnd = trimmed

          if coreEnd > bodyStart then
            var starsStart = coreEnd
            while starsStart > bodyStart && cps(starsStart - 1) == '*'.toInt do starsStart -= 1
            if starsStart > bodyStart then
              outSpans += Span(os(i), oe(coreEnd - 1))

          i = math.max(bodyEnd, bodyStart)

  // ---------------------------------------------------------------------------
  // Span aggregation, merging, and single-pass application
  // ---------------------------------------------------------------------------

  private def collectAllSpansAcrossViews(
      views: Vector[MappedView],
      expandedSecrets: Vector[Array[Int]]
  ): mutable.ArrayBuffer[Span] =
    val spans = mutable.ArrayBuffer.empty[Span]
    var idx = 0
    while idx < views.length do
      val view = views(idx)
      collectExplicitSecretSpans(view, expandedSecrets, spans)
      collectAuthSchemeSpans(view, spans)
      collectV1HexSpans(view, spans)
      collectCredentialPrefixSpans(view, spans)
      idx += 1
    spans

  private def applySpans(text: String, rawSpans: mutable.ArrayBuffer[Span]): String =
    val textLen = text.length
    val valid = rawSpans.filter(s => s.start >= 0 && s.start < s.end && s.end <= textLen)
    if valid.isEmpty then return text

    val sorted = valid.sortWith { (a, b) =>
      if a.start != b.start then a.start < b.start else a.end < b.end
    }
    val merged = mutable.ArrayBuffer.empty[Span]
    merged += sorted(0)
    var idx = 1
    while idx < sorted.length do
      val curr = sorted(idx)
      val last = merged(merged.length - 1)
      if curr.start <= last.end then
        if curr.end > last.end then merged(merged.length - 1) = Span(last.start, curr.end)
      else merged += curr
      idx += 1

    val out = new java.lang.StringBuilder(textLen)
    var cursor = 0
    var mIdx = 0
    while mIdx < merged.length do
      val sp = merged(mIdx)
      if sp.start > cursor then out.append(text, cursor, sp.start)
      out.append(Redacted)
      cursor = sp.end
      mIdx += 1
    if cursor < textLen then out.append(text, cursor, textLen)
    out.toString

  // ---------------------------------------------------------------------------
  // Low-level character helpers
  // ---------------------------------------------------------------------------

  private[core] def isPrintableAsciiOnly(value: String): Boolean =
    var i = 0
    val len = value.length
    while i < len do
      val c = value.charAt(i)
      if c < 0x21 || c > 0x7e then return false
      i += 1
    true

  private[core] def startsWithAsciiCi(text: String, offset: Int, targetLower: String): Boolean =
    val tLen = targetLower.length
    if offset < 0 || offset + tLen > text.length then false
    else
      var k = 0
      while k < tLen do
        var c = text.charAt(offset + k).toInt
        if c >= 'A' && c <= 'Z' then c += 32
        if c != targetLower.charAt(k).toInt then return false
        k += 1
      true

  private def startsWithAsciiCiCps(cps: Array[Int], offset: Int, targetLower: String): Boolean =
    val tLen = targetLower.length
    if offset < 0 || offset + tLen > cps.length then false
    else
      var k = 0
      while k < tLen do
        var c = cps(offset + k)
        if c >= 'A'.toInt && c <= 'Z'.toInt then c += 32
        if c != targetLower.charAt(k).toInt then return false
        k += 1
      true

  private def startsWithRedactedCps(cps: Array[Int], offset: Int): Boolean =
    val rLen = Redacted.length
    if offset < 0 || offset + rLen > cps.length then false
    else
      var k = 0
      while k < rLen do
        if cps(offset + k) != Redacted.charAt(k).toInt then return false
        k += 1
      true

  private def isDisallowedControlCode(code: Int): Boolean =
    code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code == 0x2028 || code == 0x2029

  private def isStrippableControlCode(code: Int): Boolean =
    (code >= 0x00 && code <= 0x08) ||
      code == 0x0b || code == 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f)

  private def isLoneSurrogateCode(code: Int): Boolean =
    code >= 0xd800 && code <= 0xdfff

  private def isHexCode(code: Int): Boolean =
    (code >= '0'.toInt && code <= '9'.toInt) ||
      (code >= 'A'.toInt && code <= 'F'.toInt) ||
      (code >= 'a'.toInt && code <= 'f'.toInt)

  private def hexValue(code: Int): Int =
    if code >= '0'.toInt && code <= '9'.toInt then code - '0'.toInt
    else if code >= 'A'.toInt && code <= 'F'.toInt then code - 'A'.toInt + 10
    else if code >= 'a'.toInt && code <= 'f'.toInt then code - 'a'.toInt + 10
    else -1

  private def isAsciiAlpha(code: Int): Boolean =
    (code >= 'A'.toInt && code <= 'Z'.toInt) || (code >= 'a'.toInt && code <= 'z'.toInt)

  private def isAsciiAlnum(code: Int): Boolean =
    (code >= '0'.toInt && code <= '9'.toInt) || isAsciiAlpha(code)

  private def isAsciiSpace(code: Int): Boolean =
    code == ' '.toInt || code == '\t'.toInt || code == '\n'.toInt ||
      code == '\r'.toInt || code == 0x0b || code == 0x0c

  private def isAuthSeparator(code: Int): Boolean =
    isAsciiSpace(code) || code == '+'.toInt

  private def isV1Whitespace(code: Int): Boolean =
    isAsciiSpace(code)

  private def isCredentialDelimiter(code: Int): Boolean = code match
    case '"' | '\'' | '`' | '<' | '>' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '\\' | '&' =>
      true
    case _ => false

  private def isCredentialBodyChar(code: Int): Boolean =
    code > 0x20 && code < 0x7f && !isCredentialDelimiter(code)

  private def isAuthTokenChar(code: Int): Boolean =
    code > 0x20 && code < 0x7f && !isCredentialDelimiter(code)

  private def isBasicTokenChar(code: Int): Boolean =
    isAsciiAlnum(code) || code == '+'.toInt || code == '/'.toInt ||
      code == '='.toInt || code == ':'.toInt || code == '-'.toInt || code == '_'.toInt

  private def codePointsToString(cps: Array[Int]): String =
    val sb = new java.lang.StringBuilder(cps.length)
    var i = 0
    while i < cps.length do
      val cp = cps(i)
      if Character.isBmpCodePoint(cp) then sb.append(cp.toChar)
      else sb.appendCodePoint(cp)
      i += 1
    sb.toString

  private def decodeUtf8Replacing(bytes: Array[Byte]): String =
    try
      StandardCharsets.UTF_8
        .newDecoder()
        .onMalformedInput(CodingErrorAction.REPLACE)
        .onUnmappableCharacter(CodingErrorAction.REPLACE)
        .decode(ByteBuffer.wrap(bytes))
        .toString
    catch case _: CharacterCodingException => "\ufffd"

  private[core] def rfc3986EncodeBytes(bytes: Array[Byte], uppercaseHex: Boolean): String =
    val out = new java.lang.StringBuilder(bytes.length)
    var i = 0
    while i < bytes.length do
      val b = bytes(i) & 0xff
      val unreserved =
        (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
          b == '-' || b == '.' || b == '_' || b == '~'
      if unreserved then out.append(b.toChar)
      else
        out.append('%')
        val hi = Character.forDigit(b >>> 4, 16)
        val lo = Character.forDigit(b & 0x0f, 16)
        out.append(if uppercaseHex then Character.toUpperCase(hi) else hi)
        out.append(if uppercaseHex then Character.toUpperCase(lo) else lo)
      i += 1
    out.toString

  private def jsonEscapeContent(s: String): String =
    val out = new java.lang.StringBuilder(s.length)
    var i = 0
    while i < s.length do
      val c = s.charAt(i)
      c match
        case '"'  => out.append("\\\"")
        case '\\' => out.append("\\\\")
        case '\b' => out.append("\\b")
        case '\f' => out.append("\\f")
        case '\n' => out.append("\\n")
        case '\r' => out.append("\\r")
        case '\t' => out.append("\\t")
        case _ if c < 0x20 =>
          out.append(String.format(Locale.ROOT, "\\u%04x", Integer.valueOf(c.toInt)))
        case _ => out.append(c)
      i += 1
    out.toString
