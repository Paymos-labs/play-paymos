package io.paymos.play.core

import play.api.libs.json.{JsArray, JsBoolean, JsNull, JsNumber, JsObject, JsString, JsValue}
import java.util.Locale
import scala.collection.immutable.ListMap
import scala.collection.mutable

/** Strict RFC 8259 JSON parser, serializer, and Play JSON converter with bounded nesting depth,
  * duplicate object key rejection, and strict surrogate handling.
  */
object PaymosJson:

  /** Maximum allowed JSON object/array nesting depth. */
  val DefaultMaxDepth: Int = 32

  /** Maximum allowed absolute decimal exponent in JSON numbers (defends against BigDecimal DoS). */
  val MaxJsonExponent: Int = 10_000

  /** Exception thrown when JSON input violates strict RFC 8259 rules. */
  final class JsonException(message: String) extends RuntimeException(message)

  /** Parses a strict RFC 8259 JSON object rejecting duplicate keys, excess depth, and
    * (by default) unpaired UTF-16 surrogates.
    */
  def parseObject(
      json: String,
      maxDepth: Int = DefaultMaxDepth,
      rejectLoneSurrogates: Boolean = true
  ): Map[String, Any] =
    parseValue(json, maxDepth, rejectLoneSurrogates) match
      case m: Map[?, ?] => m.asInstanceOf[Map[String, Any]]
      case _            => throw new JsonException("Expected a JSON object.")

  /** Parses any strict RFC 8259 JSON value. */
  def parseValue(
      json: String,
      maxDepth: Int = DefaultMaxDepth,
      rejectLoneSurrogates: Boolean = true
  ): Any =
    if json == null then throw new JsonException("JSON input must not be null.")
    if rejectLoneSurrogates && PaymosRedactor.containsUnpairedSurrogate(json) then
      throw new JsonException("JSON input must not contain unpaired UTF-16 surrogates.")
    val parser = new Parser(json, maxDepth, rejectLoneSurrogates)
    val value = parser.parseRoot()
    value

  /** Serializes a canonical Scala Map/Seq/String/Number/Boolean/null structure to compact UTF-8 JSON. */
  def stringify(value: Any): String =
    val sb = new java.lang.StringBuilder(128)
    writeValue(sb, value)
    sb.toString

  /** Converts a parsed Paymos JSON object map into an idiomatic Play `JsObject`. */
  def toPlayJsObject(map: Map[String, Any]): JsObject =
    JsObject(map.iterator.map { case (k, v) => k -> toPlayJsValue(v) }.toSeq)

  /** Converts a parsed Paymos JSON value into an idiomatic Play `JsValue`. */
  def toPlayJsValue(value: Any): JsValue = value match
    case null         => JsNull
    case b: Boolean   => JsBoolean(b)
    case s: String    => JsString(s)
    case n: BigDecimal => JsNumber(n)
    case n: Long      => JsNumber(BigDecimal(n))
    case n: Int       => JsNumber(BigDecimal(n))
    case m: Map[?, ?] => toPlayJsObject(m.asInstanceOf[Map[String, Any]])
    case xs: Seq[?]   => JsArray(xs.map(toPlayJsValue))
    case other        => JsString(String.valueOf(other))

  def getString(obj: Map[String, Any], key: String): Option[String] =
    obj.get(key) match
      case Some(s: String) => Some(s)
      case _               => None

  def getLong(obj: Map[String, Any], key: String): Option[Long] =
    obj.get(key) match
      case Some(l: Long) => Some(l)
      case Some(i: Int)  => Some(i.toLong)
      case Some(bd: BigDecimal) =>
        val u = bd.underlying
        if u.signum() == 0 then Some(0L)
        else
          val mag = u.precision.toLong - u.scale.toLong
          if mag >= 1L && mag <= 19L && u.scale.toLong <= MaxJsonExponent.toLong &&
            bd.isWhole && bd.isValidLong
          then Some(bd.toLongExact)
          else None
      case _ => None

  def getObject(obj: Map[String, Any], key: String): Option[Map[String, Any]] =
    obj.get(key) match
      case Some(m: Map[?, ?]) => Some(m.asInstanceOf[Map[String, Any]])
      case _                  => None

  def getArray(obj: Map[String, Any], key: String): Option[Vector[Any]] =
    obj.get(key) match
      case Some(v: Vector[?]) => Some(v.asInstanceOf[Vector[Any]])
      case Some(s: Seq[?])    => Some(s.toVector)
      case _                  => None

  private def writeValue(sb: java.lang.StringBuilder, value: Any): Unit = value match
    case null       => sb.append("null")
    case b: Boolean => sb.append(if b then "true" else "false")
    case s: String  => writeString(sb, s)
    case l: Long    => sb.append(l)
    case i: Int     => sb.append(i)
    case bd: BigDecimal => sb.append(bd.toString)
    case m: Map[?, ?] =>
      sb.append('{')
      var first = true
      for (k, v) <- m do
        if !first then sb.append(',')
        first = false
        writeString(sb, String.valueOf(k))
        sb.append(':')
        writeValue(sb, v)
      sb.append('}')
    case xs: Seq[?] =>
      sb.append('[')
      var first = true
      for item <- xs do
        if !first then sb.append(',')
        first = false
        writeValue(sb, item)
      sb.append(']')
    case other => writeString(sb, String.valueOf(other))

  private def writeString(sb: java.lang.StringBuilder, s: String): Unit =
    sb.append('"')
    var i = 0
    val len = s.length
    while i < len do
      val c = s.charAt(i)
      c match
        case '"'  => sb.append("\\\"")
        case '\\' => sb.append("\\\\")
        case '\b' => sb.append("\\b")
        case '\f' => sb.append("\\f")
        case '\n' => sb.append("\\n")
        case '\r' => sb.append("\\r")
        case '\t' => sb.append("\\t")
        case _ if c < 0x20 =>
          sb.append(String.format(Locale.ROOT, "\\u%04x", Integer.valueOf(c.toInt)))
        case _ if Character.isHighSurrogate(c) =>
          if i + 1 < len && Character.isLowSurrogate(s.charAt(i + 1)) then
            sb.append(c)
            sb.append(s.charAt(i + 1))
            i += 1
          else sb.append('\ufffd')
        case _ if Character.isLowSurrogate(c) =>
          sb.append('\ufffd')
        case _ => sb.append(c)
      i += 1
    sb.append('"')

  private final class Parser(src: String, maxDepth: Int, rejectLoneSurrogates: Boolean):
    private val len = src.length
    private var pos = 0

    def parseRoot(): Any =
      skipWs()
      val v = parseAny(0)
      skipWs()
      if pos != len then throw new JsonException("Unexpected trailing characters in JSON.")
      v

    private def skipWs(): Unit =
      while pos < len && isJsonWs(src.charAt(pos)) do pos += 1

    private def isJsonWs(c: Char): Boolean =
      c == ' ' || c == '\t' || c == '\r' || c == '\n'

    private def parseAny(depth: Int): Any =
      if pos >= len then throw new JsonException("Unexpected end of JSON input.")
      src.charAt(pos) match
        case '{' => parseObjectNode(depth + 1)
        case '[' => parseArrayNode(depth + 1)
        case '"' => parseStringNode()
        case 't' => expectLiteral("true", true)
        case 'f' => expectLiteral("false", false)
        case 'n' => expectLiteral("null", null)
        case c if c == '-' || (c >= '0' && c <= '9') => parseNumberNode()
        case _ => throw new JsonException("Unexpected JSON token.")

    private def parseObjectNode(depth: Int): Map[String, Any] =
      if depth > maxDepth then throw new JsonException("JSON nesting depth exceeded.")
      pos += 1 // '{'
      skipWs()
      val builder = ListMap.newBuilder[String, Any]
      val seenKeys = mutable.HashSet.empty[String]
      if pos < len && src.charAt(pos) == '}' then
        pos += 1
        return builder.result()
      var done = false
      while !done do
        skipWs()
        if pos >= len || src.charAt(pos) != '"' then
          throw new JsonException("Expected JSON object key string.")
        val key = parseStringNode()
        if !seenKeys.add(key) then throw new JsonException("Duplicate JSON object key.")
        skipWs()
        if pos >= len || src.charAt(pos) != ':' then
          throw new JsonException("Expected ':' after JSON object key.")
        pos += 1
        skipWs()
        val value = parseAny(depth)
        builder += (key -> value)
        skipWs()
        if pos >= len then throw new JsonException("Unterminated JSON object.")
        src.charAt(pos) match
          case ',' => pos += 1
          case '}' =>
            pos += 1
            done = true
          case _ => throw new JsonException("Expected ',' or '}' in JSON object.")
      builder.result()

    private def parseArrayNode(depth: Int): Vector[Any] =
      if depth > maxDepth then throw new JsonException("JSON nesting depth exceeded.")
      pos += 1 // '['
      skipWs()
      val builder = Vector.newBuilder[Any]
      if pos < len && src.charAt(pos) == ']' then
        pos += 1
        return builder.result()
      var done = false
      while !done do
        skipWs()
        builder += parseAny(depth)
        skipWs()
        if pos >= len then throw new JsonException("Unterminated JSON array.")
        src.charAt(pos) match
          case ',' => pos += 1
          case ']' =>
            pos += 1
            done = true
          case _ => throw new JsonException("Expected ',' or ']' in JSON array.")
      builder.result()

    private def parseStringNode(): String =
      pos += 1 // '"'
      val sb = new java.lang.StringBuilder()
      while pos < len do
        val c = src.charAt(pos)
        if c == '"' then
          pos += 1
          return sb.toString
        else if c < 0x20 then
          throw new JsonException("Unescaped control character in JSON string.")
        else if c == '\\' then
          pos += 1
          if pos >= len then throw new JsonException("Unterminated escape sequence in JSON string.")
          src.charAt(pos) match
            case '"'  => sb.append('"'); pos += 1
            case '\\' => sb.append('\\'); pos += 1
            case '/'  => sb.append('/'); pos += 1
            case 'b'  => sb.append('\b'); pos += 1
            case 'f'  => sb.append('\f'); pos += 1
            case 'n'  => sb.append('\n'); pos += 1
            case 'r'  => sb.append('\r'); pos += 1
            case 't'  => sb.append('\t'); pos += 1
            case 'u'  =>
              pos += 1
              val unit = readHex4()
              if Character.isHighSurrogate(unit) then
                if pos + 5 < len && src.charAt(pos) == '\\' && src.charAt(pos + 1) == 'u' then
                  val saved = pos
                  pos += 2
                  val low = readHex4()
                  if Character.isLowSurrogate(low) then
                    sb.append(unit)
                    sb.append(low)
                  else if rejectLoneSurrogates then
                    throw new JsonException("Unpaired UTF-16 high surrogate in JSON string.")
                  else
                    pos = saved
                else if rejectLoneSurrogates then
                  throw new JsonException("Unpaired UTF-16 high surrogate in JSON string.")
              else if Character.isLowSurrogate(unit) then
                if rejectLoneSurrogates then
                  throw new JsonException("Unpaired UTF-16 low surrogate in JSON string.")
              else sb.append(unit)
            case _ => throw new JsonException("Invalid escape character in JSON string.")
        else if Character.isHighSurrogate(c) then
          if pos + 1 < len && Character.isLowSurrogate(src.charAt(pos + 1)) then
            sb.append(c)
            sb.append(src.charAt(pos + 1))
            pos += 2
          else if rejectLoneSurrogates then
            throw new JsonException("Unpaired UTF-16 high surrogate in JSON string.")
          else pos += 1
        else if Character.isLowSurrogate(c) then
          if rejectLoneSurrogates then
            throw new JsonException("Unpaired UTF-16 low surrogate in JSON string.")
          else pos += 1
        else
          sb.append(c)
          pos += 1
      throw new JsonException("Unterminated JSON string.")

    private def readHex4(): Char =
      if pos + 4 > len then throw new JsonException("Incomplete \\uXXXX escape in JSON string.")
      var value = 0
      var k = 0
      while k < 4 do
        val c = src.charAt(pos + k)
        val d =
          if c >= '0' && c <= '9' then c - '0'
          else if c >= 'a' && c <= 'f' then c - 'a' + 10
          else if c >= 'A' && c <= 'F' then c - 'A' + 10
          else throw new JsonException("Invalid hex digit in \\uXXXX escape.")
        value = (value << 4) | d
        k += 1
      pos += 4
      value.toChar

    private def parseNumberNode(): Any =
      val start = pos
      if pos < len && src.charAt(pos) == '-' then pos += 1
      if pos >= len then throw new JsonException("Invalid JSON number.")
      if src.charAt(pos) == '0' then pos += 1
      else if src.charAt(pos) >= '1' && src.charAt(pos) <= '9' then
        while pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9' do pos += 1
      else throw new JsonException("Invalid JSON number.")

      var isFloat = false
      if pos < len && src.charAt(pos) == '.' then
        isFloat = true
        pos += 1
        if pos >= len || src.charAt(pos) < '0' || src.charAt(pos) > '9' then
          throw new JsonException("Invalid fractional JSON number.")
        while pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9' do pos += 1

      if pos < len && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E') then
        isFloat = true
        pos += 1
        if pos < len && (src.charAt(pos) == '+' || src.charAt(pos) == '-') then pos += 1
        if pos >= len || src.charAt(pos) < '0' || src.charAt(pos) > '9' then
          throw new JsonException("Invalid exponent in JSON number.")
        var expAbs = 0L
        while pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9' do
          val d = src.charAt(pos) - '0'
          if expAbs <= MaxJsonExponent.toLong then expAbs = expAbs * 10L + d
          pos += 1
        if expAbs > MaxJsonExponent.toLong then
          throw new JsonException(
            s"JSON number exponent out of supported range (-$MaxJsonExponent..$MaxJsonExponent)."
          )

      val raw = src.substring(start, pos)
      if !isFloat then
        try java.lang.Long.parseLong(raw)
        catch
          case _: NumberFormatException =>
            try BigDecimal(raw)
            catch
              case _: NumberFormatException | _: ArithmeticException =>
                throw new JsonException("Invalid JSON integer number.")
      else
        try BigDecimal(raw)
        catch
          case _: NumberFormatException | _: ArithmeticException =>
            throw new JsonException("Invalid JSON decimal number.")

    private def expectLiteral(lit: String, value: Any): Any =
      if pos + lit.length <= len && src.regionMatches(pos, lit, 0, lit.length) then
        pos += lit.length
        value
      else throw new JsonException(s"Expected JSON literal '$lit'.")
