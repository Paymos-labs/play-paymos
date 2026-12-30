package io.paymos.play.core

import play.api.mvc.{Result, Results}
import java.net.URI
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.regex.Pattern
import scala.collection.immutable.ListMap
import scala.collection.mutable

/** Strict RFC 9457 Problem Details representation, parser, serializer, and Play Framework `Result`
  * builder for Paymos Merchant API errors and webhook error envelopes.
  */
final case class PaymosProblemDetails(
    typeUri: String,
    title: String,
    status: Int,
    detail: String,
    code: Option[String] = None,
    field: Option[String] = None,
    traceId: Option[String] = None,
    errors: Vector[PaymosProblemDetails.FieldError] = Vector.empty
):
  require(status >= 400 && status <= 599, "RFC 9457 ProblemDetails status must be between 400 and 599.")
  require(title != null && title.nonEmpty, "ProblemDetails title is required.")
  require(detail != null && detail.nonEmpty, "ProblemDetails detail is required.")
  require(
    PaymosProblemDetails.isValidTypeUri(typeUri),
    "RFC 9457 ProblemDetails type must be 'about:blank' or a safe https://paymos.io/... URI."
  )
  require(
    code.forall(c => PaymosProblemDetails.isSafeCode(c)),
    "Problem code must match ^[a-z0-9_.-]{1,64}$ and must not contain Paymos credential prefixes."
  )
  require(
    errors.length <= PaymosProblemDetails.MaxFieldErrors,
    s"ProblemDetails errors cannot exceed ${PaymosProblemDetails.MaxFieldErrors} entries."
  )

  /** Converts this Problem Details envelope into an ordered map matching RFC 9457 wire format. */
  def toMap: Map[String, Any] =
    val b = ListMap.newBuilder[String, Any]
    b += ("type" -> typeUri)
    b += ("title" -> title)
    b += ("status" -> status)
    b += ("detail" -> detail)
    code.foreach(c => b += ("code" -> c))
    field.foreach(f => b += ("field" -> f))
    traceId.foreach(t => b += ("trace_id" -> t))
    if errors.nonEmpty then
      val errItems = errors.map { item =>
        val eb = ListMap.newBuilder[String, Any]
        eb += ("code" -> item.code)
        item.field.foreach(f => eb += ("field" -> f))
        eb += ("message" -> item.message)
        eb.result()
      }
      b += ("errors" -> errItems)
    b.result()

  /** Serializes this RFC 9457 envelope to compact UTF-8 JSON. */
  def toJson: String = PaymosJson.stringify(toMap)

  /** Converts this RFC 9457 envelope into an immutable Play `Result` with
    * `Content-Type: application/problem+json; charset=utf-8`,
    * `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
    */
  def toPlayResult(extraHeaders: Seq[(String, String)] = Seq.empty): Result =
    val safeExtras = extraHeaders.filter { case (k, v) =>
      k != null && v != null &&
        PaymosWebhookVerifier.isValidRfc9110HeaderName(k) &&
        !PaymosRedactor.containsControlChar(v) &&
        !PaymosRedactor.containsUnpairedSurrogate(v) &&
        !PaymosProblemDetails.ForbiddenExtraHeaderNames.contains(k.toLowerCase(Locale.ROOT))
    }
    val allHeaders = Seq(
      "X-Content-Type-Options" -> "nosniff",
      "Cache-Control" -> "no-store"
    ) ++ safeExtras
    Results
      .Status(status)(toJson)
      .as(PaymosProblemDetails.ProblemJsonMediaType)
      .withHeaders(allHeaders*)

  /** Returns a compact, redacted single-line summary safe for structured logs. */
  def toSafeSummary: String =
    val sb = new java.lang.StringBuilder()
    sb.append("HTTP ").append(status).append(' ')
    code.filter(_.trim.nonEmpty).foreach(c => sb.append('[').append(c).append("] "))
    if detail.trim.nonEmpty then sb.append(detail)
    else if title.trim.nonEmpty then sb.append(title)
    else sb.append("Request failed.")
    field.filter(_.trim.nonEmpty) match
      case Some(f) => sb.append(" (field: ").append(f).append(')')
      case None =>
        errors.headOption.foreach { first =>
          sb.append(" (")
          first.field.filter(_.trim.nonEmpty).foreach(f => sb.append(f).append(": "))
          sb.append(first.message).append(')')
        }
    sb.toString

object PaymosProblemDetails:

  /** Base RFC 9457 Problem Details media type without charset parameter. */
  val ProblemJsonMediaTypeBase: String = "application/problem+json"

  /** Canonical RFC 9457 Problem Details media type with UTF-8 charset. */
  val ProblemJsonMediaType: String = "application/problem+json; charset=utf-8"

  /** Canonical Paymos RFC 9457 error documentation base URL. */
  val ErrorCodesDocsUrl: String = PaymosCatalog.ErrorCodesDocsUrl

  /** Maximum number of field errors accepted from an RFC 9457 `errors` array. */
  val MaxFieldErrors: Int = 50

  /** Maximum length of sanitized problem text fields. */
  val MaxTextLength: Int = 512

  /** Maximum raw JSON payload size accepted by strict and fallback parsers (1 MiB). */
  val MaxBodyBytes: Int = PaymosCatalog.MaxProblemBodyBytes

  private val ValidCodePattern: Pattern = Pattern.compile("\\A[a-z0-9_.-]{1,64}\\z")
  private val SafeFragmentPattern: Pattern = Pattern.compile("\\A[A-Za-z0-9_.-]{1,128}\\z")

  private[core] val ForbiddenExtraHeaderNames: Set[String] = Set(
    "content-type",
    "content-length",
    "transfer-encoding",
    "x-content-type-options",
    "cache-control",
    "authorization",
    "set-cookie",
    "cookie"
  )

  /** Individual field validation failure item inside an RFC 9457 `errors` array. */
  final case class FieldError(
      code: String,
      field: Option[String],
      message: String
  ):
    require(
      isSafeCode(code),
      "FieldError code must match ^[a-z0-9_.-]{1,64}$ and must not contain Paymos credential prefixes."
    )
    require(message != null && message.nonEmpty, "FieldError message is required.")

  def isValidCode(code: String): Boolean =
    code != null && ValidCodePattern.matcher(code).matches()

  def isSafeCode(code: String, activeSecrets: Seq[String] = Seq.empty): Boolean =
    isValidCode(code) &&
      !PaymosCheckoutUrlValidator.containsDisallowedCredentialPrefix(code) &&
      PaymosRedactor.sanitizeForDisplay(code, activeSecrets) == code

  /** Returns `true` iff `uri` is strictly `"about:blank"` or a safe printable-ASCII
    * `https://paymos.io/...` URI without credentials, explicit ports, query strings,
    * disallowed URI delimiters, traversal segments, encoded controls, or raw/encoded secrets.
    */
  def isValidTypeUri(uri: String, activeSecrets: Seq[String] = Seq.empty): Boolean =
    if uri == null || uri.isEmpty || uri.length > MaxTextLength then return false
    if uri == "about:blank" then return true
    if !PaymosCheckoutUrlValidator.isPrintableAsciiOnly(uri) ||
      PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(uri)
    then return false
    var i = 0
    while i < uri.length do
      uri.charAt(i) match
        case '\\' | '@' | '?' | ';' => return false
        case _                      =>
      i += 1
    if !uri.startsWith("https://paymos.io") then return false

    val rest = uri.substring("https://paymos.io".length)
    val (pathPart, fragmentPart) =
      if rest.isEmpty then ("/", None)
      else if rest.charAt(0) == '/' then
        val hashIdx = rest.indexOf('#')
        if hashIdx >= 0 then (rest.substring(0, hashIdx), Some(rest.substring(hashIdx + 1)))
        else (rest, None)
      else if rest.charAt(0) == '#' then ("/", Some(rest.substring(1)))
      else return false

    val parsedUri =
      try URI.create(uri)
      catch case _: IllegalArgumentException => return false

    if parsedUri.getScheme != "https" ||
      parsedUri.getHost != "paymos.io" ||
      parsedUri.getPort != -1 ||
      parsedUri.getRawUserInfo != null ||
      parsedUri.getRawQuery != null
    then return false

    try PaymosCheckoutUrlValidator.validateApiPath(pathPart)
    catch case _: IllegalArgumentException => return false

    if fragmentPart.exists(f => !SafeFragmentPattern.matcher(f).matches()) then return false

    val pathPasses = PaymosCheckoutUrlValidator.inspectMultiPassBestEffort(pathPart)
    val uriPasses = PaymosCheckoutUrlValidator.inspectMultiPassBestEffort(uri)
    if pathPasses.exceededMaxPasses || uriPasses.exceededMaxPasses then return false

    pathPasses.passes.forall(p => isSafeDecodedTypePass(p, activeSecrets)) &&
      uriPasses.passes.forall(p => isSafeDecodedTypePass(p, activeSecrets))

  private def isSafeDecodedTypePass(pass: String, activeSecrets: Seq[String]): Boolean =
    !PaymosRedactor.containsControlChar(pass) &&
      !PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(pass) &&
      !PaymosCheckoutUrlValidator.containsDisallowedCredentialPrefix(pass) &&
      PaymosRedactor.redact(pass, activeSecrets) == pass

  def typeUriForCode(code: String): String =
    if isSafeCode(code) then s"$ErrorCodesDocsUrl#$code" else ErrorCodesDocsUrl

  def defaultCodeForStatus(httpStatus: Int): String =
    PaymosCatalog.httpErrorCategory(httpStatus).getOrElse {
      httpStatus match
        case 405 => "method_not_allowed"
        case 413 => "payload_too_large"
        case 415 => "unsupported_media_type"
        case 502 => "bad_gateway"
        case 504 => "request_timeout"
        case _   => "api_error"
    }

  def defaultTitleForStatus(httpStatus: Int): String = httpStatus match
    case 400 => "Bad Request"
    case 401 => "Unauthorized"
    case 403 => "Forbidden"
    case 404 => "Not Found"
    case 405 => "Method Not Allowed"
    case 409 => "Conflict"
    case 410 => "Gone"
    case 413 => "Payload Too Large"
    case 415 => "Unsupported Media Type"
    case 429 => "Too Many Requests"
    case 500 => "Internal Server Error"
    case 502 => "Bad Gateway"
    case 503 => "Service Unavailable"
    case 504 => "Gateway Timeout"
    case _   => "Paymos API Error"

  /** Constructs a canonical HTTP `403 Forbidden` RFC 9457 Problem Details envelope for webhook
    * environment mismatches (`code = "environment_mismatch"`).
    *
    * Calling `.toPlayResult()` emits `Content-Type: application/problem+json; charset=utf-8`,
    * `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
    */
  def environmentMismatch(
      detail: String = "Webhook event environment does not match configured credentials."
  ): PaymosProblemDetails =
    localError(
      status = 403,
      code = "environment_mismatch",
      title = "Forbidden",
      detail = detail
    )

  /** Constructs a sanitized, redacted local RFC 9457 Problem Details envelope (never leaking secrets). */
  def localError(
      status: Int,
      code: String,
      title: String,
      detail: String,
      field: Option[String] = None,
      errors: Seq[FieldError] = Seq.empty,
      activeSecrets: Seq[String] = Seq.empty
  ): PaymosProblemDetails =
    require(status >= 400 && status <= 599, "RFC 9457 ProblemDetails status must be between 400 and 599.")
    val safeCode =
      if isSafeCode(code, activeSecrets) then code
      else defaultCodeForStatus(status)
    val cleanedTitle = cleanText(title, 160, activeSecrets)
    val cleanedDetail = cleanText(detail, MaxTextLength, activeSecrets)
    val safeTitle = if cleanedTitle.nonEmpty then cleanedTitle else defaultTitleForStatus(status)
    val safeDetail = if cleanedDetail.nonEmpty then cleanedDetail else safeTitle
    val safeField = field.map(f => cleanText(f, 128, activeSecrets)).filter(_.nonEmpty)
    val safeErrors = errors.take(MaxFieldErrors).flatMap { fe =>
      val cleanMsg = cleanText(fe.message, 240, activeSecrets)
      if cleanMsg.isEmpty then None
      else
        val feCode =
          if isSafeCode(fe.code, activeSecrets) then fe.code
          else defaultCodeForStatus(status)
        val feField = fe.field.map(f => cleanText(f, 128, activeSecrets)).filter(_.nonEmpty)
        Some(FieldError(feCode, feField, cleanMsg))
    }.toVector
    PaymosProblemDetails(
      typeUri = typeUriForCode(safeCode),
      title = safeTitle,
      status = status,
      detail = safeDetail,
      code = Some(safeCode),
      field = safeField,
      traceId = None,
      errors = safeErrors
    )

  /** Strictly parses an RFC 9457 Problem Details JSON response body, returning `None` if malformed
    * or untrusted. Resiliently strips lone UTF-16 surrogates from upstream JSON text fields.
    */
  def parseStrict(
      rawBody: String,
      expectedHttpStatus: Option[Int] = None,
      activeSecrets: Seq[String] = Seq.empty
  ): Option[PaymosProblemDetails] =
    if rawBody == null || rawBody.trim.isEmpty then return None
    if rawBody.length > MaxBodyBytes || rawBody.getBytes(StandardCharsets.UTF_8).length > MaxBodyBytes then
      return None
    if expectedHttpStatus.exists(s => s < 400 || s > 599) then return None
    val map =
      try PaymosJson.parseObject(rawBody, rejectLoneSurrogates = false)
      catch case _: PaymosJson.JsonException => return None
    parseStrictMap(map, expectedHttpStatus, activeSecrets)

  /** Strictly parses a pre-decoded JSON object map as an RFC 9457 Problem Details envelope. */
  def parseStrictMap(
      map: Map[String, Any],
      expectedHttpStatus: Option[Int] = None,
      activeSecrets: Seq[String] = Seq.empty
  ): Option[PaymosProblemDetails] =
    if map == null then return None
    if expectedHttpStatus.exists(s => s < 400 || s > 599) then return None

    val bodyStatus: Option[Int] = map.get("status") match
      case None | Some(null) => None
      case Some(_) =>
        PaymosJson.getLong(map, "status") match
          case Some(s) if s >= 400L && s <= 599L =>
            val intStatus = s.toInt
            if expectedHttpStatus.exists(_ != intStatus) then return None
            Some(intStatus)
          case _ => return None

    val resolvedStatus = bodyStatus.orElse(expectedHttpStatus) match
      case Some(s) if s >= 400 && s <= 599 => s
      case _                               => return None

    val resolvedType: String = map.get("type") match
      case None | Some(null) => "about:blank"
      case Some(s: String) if isValidTypeUri(s, activeSecrets) => s
      case _ => return None

    val resolvedCode: Option[String] = map.get("code") match
      case None | Some(null) => None
      case Some(s: String) if isSafeCode(s, activeSecrets) => Some(s)
      case _ => return None

    def optStringField(name: String): Either[Unit, Option[String]] =
      map.get(name) match
        case None | Some(null) => Right(None)
        case Some(s: String)   => Right(Some(s))
        case _                 => Left(())

    val rawFieldsOpt = for
      rawTitle <- optStringField("title")
      rawDetail <- optStringField("detail")
      rawField <- optStringField("field")
      rawTraceId <- optStringField("trace_id")
    yield (rawTitle, rawDetail, rawField, rawTraceId)

    val (rawTitle, rawDetail, rawField, rawTraceId) = rawFieldsOpt match
      case Right(v) => v
      case Left(_)  => return None

    val cleanedTitle = rawTitle.map(t => cleanText(t, 160, activeSecrets)).getOrElse("")
    val cleanedDetail = rawDetail.map(d => cleanText(d, MaxTextLength, activeSecrets)).getOrElse("")
    val cleanedField = rawField.map(f => cleanText(f, 128, activeSecrets)).getOrElse("")
    val cleanedTraceId = rawTraceId.map(t => cleanText(t, 128, activeSecrets)).getOrElse("")

    val fieldErrors = mutable.ArrayBuffer.empty[FieldError]
    map.get("errors") match
      case None | Some(null) => ()
      case Some(seq: Seq[?]) =>
        val it = seq.iterator
        while it.hasNext && fieldErrors.length < MaxFieldErrors do
          it.next() match
            case errMap: Map[?, ?] =>
              val m = errMap.asInstanceOf[Map[String, Any]]
              val errCode = PaymosJson.getString(m, "code") match
                case Some(c) if isSafeCode(c, activeSecrets) => c
                case _                                       => return None
              val errMsg = PaymosJson.getString(m, "message") match
                case Some(msg) => msg
                case None      => return None
              val errFieldRaw = m.get("field") match
                case None | Some(null) => None
                case Some(s: String)   => Some(s)
                case _                 => return None
              val cleanedMsg = cleanText(errMsg, 240, activeSecrets)
              if cleanedMsg.isEmpty then return None
              val cleanedErrField = errFieldRaw.map(f => cleanText(f, 128, activeSecrets)).filter(_.nonEmpty)
              fieldErrors += FieldError(errCode, cleanedErrField, cleanedMsg)
            case _ => return None
      case _ => return None

    val hasMarker =
      cleanedTitle.nonEmpty || cleanedDetail.nonEmpty || resolvedCode.isDefined || fieldErrors.nonEmpty
    if !hasMarker then return None

    val safeTitle = if cleanedTitle.nonEmpty then cleanedTitle else defaultTitleForStatus(resolvedStatus)
    val safeDetail = if cleanedDetail.nonEmpty then cleanedDetail else safeTitle
    Some(
      PaymosProblemDetails(
        typeUri = resolvedType,
        title = safeTitle,
        status = resolvedStatus,
        detail = safeDetail,
        code = resolvedCode,
        field = if cleanedField.isEmpty then None else Some(cleanedField),
        traceId = if cleanedTraceId.isEmpty then None else Some(cleanedTraceId),
        errors = fieldErrors.toVector
      )
    )

  /** Parses an RFC 9457 body or falls back to a safe fixed status summary (never echoing raw HTML/text). */
  def parseOrFallback(
      httpStatus: Int,
      rawBody: String,
      activeSecrets: Seq[String] = Seq.empty
  ): PaymosProblemDetails =
    val baseStatus = if httpStatus >= 400 && httpStatus <= 599 then httpStatus else 502
    if rawBody != null &&
      rawBody.trim.nonEmpty &&
      rawBody.length <= MaxBodyBytes &&
      rawBody.getBytes(StandardCharsets.UTF_8).length <= MaxBodyBytes
    then
      parseStrict(rawBody, Some(baseStatus), activeSecrets) match
        case Some(strict) => return strict
        case None =>
          try
            val map = PaymosJson.parseObject(rawBody, rejectLoneSurrogates = false)
            val cleanedTitle = PaymosJson.getString(map, "title").map(cleanText(_, 160, activeSecrets)).getOrElse("")
            val cleanedDetail = PaymosJson.getString(map, "detail").map(cleanText(_, MaxTextLength, activeSecrets)).getOrElse("")
            val cleanedField = PaymosJson.getString(map, "field").map(cleanText(_, 128, activeSecrets)).getOrElse("")
            val cleanedTraceId = PaymosJson.getString(map, "trace_id").map(cleanText(_, 128, activeSecrets)).getOrElse("")
            val rawCode = PaymosJson.getString(map, "code").orNull
            val rawType = PaymosJson.getString(map, "type").orNull

            val fieldErrors = mutable.ArrayBuffer.empty[FieldError]
            PaymosJson.getArray(map, "errors").foreach { arr =>
              for item <- arr if fieldErrors.length < MaxFieldErrors do
                item match
                  case m: Map[?, ?] =>
                    val errObj = m.asInstanceOf[Map[String, Any]]
                    for
                      rc <- PaymosJson.getString(errObj, "code")
                      rm <- PaymosJson.getString(errObj, "message")
                    do
                      val cleanMsg = cleanText(rm, 240, activeSecrets)
                      if cleanMsg.nonEmpty then
                        val safeCode =
                          if isSafeCode(rc, activeSecrets) then rc
                          else defaultCodeForStatus(baseStatus)
                        val cleanF = PaymosJson
                          .getString(errObj, "field")
                          .map(cleanText(_, 128, activeSecrets))
                          .filter(_.nonEmpty)
                        fieldErrors += FieldError(safeCode, cleanF, cleanMsg)
                  case _ => ()
            }

            val hasUsable =
              cleanedTitle.nonEmpty || cleanedDetail.nonEmpty ||
                isSafeCode(rawCode, activeSecrets) || fieldErrors.nonEmpty
            if hasUsable then
              val safeCode =
                if isSafeCode(rawCode, activeSecrets) then rawCode
                else defaultCodeForStatus(baseStatus)
              val safeType =
                if isValidTypeUri(rawType, activeSecrets) then rawType
                else typeUriForCode(safeCode)
              val safeTitle = if cleanedTitle.nonEmpty then cleanedTitle else defaultTitleForStatus(baseStatus)
              val safeDetail = if cleanedDetail.nonEmpty then cleanedDetail else safeTitle
              return PaymosProblemDetails(
                typeUri = safeType,
                title = safeTitle,
                status = baseStatus,
                detail = safeDetail,
                code = Some(safeCode),
                field = if cleanedField.isEmpty then None else Some(cleanedField),
                traceId = if cleanedTraceId.isEmpty then None else Some(cleanedTraceId),
                errors = fieldErrors.toVector
              )
          catch case _: PaymosJson.JsonException => ()

    val fallbackCode = defaultCodeForStatus(baseStatus)
    val fallbackTitle = defaultTitleForStatus(baseStatus)
    PaymosProblemDetails(
      typeUri = typeUriForCode(fallbackCode),
      title = fallbackTitle,
      status = baseStatus,
      detail = s"Paymos API returned HTTP $baseStatus ($fallbackTitle).",
      code = Some(fallbackCode)
    )

  private def cleanText(value: String, maxLen: Int, activeSecrets: Seq[String]): String =
    if value == null then ""
    else PaymosRedactor.redactAndTruncate(value, maxLen, activeSecrets)
