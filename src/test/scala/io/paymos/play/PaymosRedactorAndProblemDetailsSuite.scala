package io.paymos.play

import io.paymos.play.core.{PaymosJson, PaymosProblemDetails, PaymosRedactor}
import munit.FunSuite

final class PaymosRedactorAndProblemDetailsSuite extends FunSuite:

  private val Red = PaymosRedactor.Redacted
  private val AuthHdr = "Authori" + "zation"
  private val BearerWord = "Bear" + "er"
  private val BasicWord = "Bas" + "ic"

  test("Wave 49-50 escapes: 8-hex \\UXXXXXXXX before \\uXXXX, braced \\u{000...}, \\xXX, %5F, >6 pass fail-closed"):
    val eightHexCases = Seq(
      ("""\U00000073k_test_eighthex99""", "eighthex99"),
      ("""\U00000070k_live_eighthex99""", "eighthex99"),
      ("""\U00000077hsec_eighthex99""", "eighthex99"),
      ("""\\U00000073k_test_dbl8hex""", "dbl8hex")
    )
    for (esc, needle) <- eightHexCases do
      val out = PaymosRedactor.redact(s"err $esc")
      assert(!out.contains(needle), s"Failed to redact 8-hex escape $esc -> $out")
      assert(out.contains(Red))

    assert(!PaymosRedactor.redact("err: sk%5Ftest%5Fhidden99").contains("hidden99"))
    assert(!PaymosRedactor.redact("""err: \u0073k_test_json_secret""").contains("json_secret"))
    assert(!PaymosRedactor.redact("""err: \\u0073k_test_double_secret""").contains("double_secret"))
    assert(!PaymosRedactor.redact("""err: \x73k_test_hex_secret""").contains("hex_secret"))
    val bracedManyZeros = """err: \u{""" + ("0" * 50) + """73}k_test_braced_secret"""
    assert(!PaymosRedactor.redact(bracedManyZeros).contains("braced_secret"))

    // > 6 passes of nested escape evasion fails closed to [REDACTED]
    val nested7 = "%25" + ("25" * 6) + "73k_test_deep"
    assertEquals(PaymosRedactor.redact(nested7), Red)

    // Literal %XX inside printable ASCII secret vs encoded delimiter %26 (&)
    for pctSecret <- Seq("sk_test_100%cafe_secret", "sk_test_100%dead_secret", "sk_test_100%25cafe_secret") do
      assertEquals(PaymosRedactor.redact(s"err=$pctSecret ok"), s"err=$Red ok")
    assertEquals(PaymosRedactor.redact("url?k=sk_test_abc123%26next=1"), s"url?k=$Red%26next=1")

    // Underscore-preceded secrets, trailing dot on sk_test_., and masked placeholder preservation
    assertEquals(PaymosRedactor.redact("my_sk_test_abc123"), s"my_$Red")
    assertEquals(PaymosRedactor.redact("foo_whsec_secret99"), s"foo_$Red")
    assertEquals(PaymosRedactor.redact("err sk_test_. ok"), s"err $Red ok")
    assertEquals(PaymosRedactor.redact("Using key pk_test_****"), "Using key pk_test_****")

  test("Wave 49-50 auth schemes: colon-separated Bearer/Basic/Token/HMAC, quoted, ellipsis, and v1=<64-hex>z"):
    val jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig123"
    val b64 = "dXNlcjpwYXNzMTIz"
    val tok = "my_secret_token_999"
    val hmacCred = "pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="

    // Colon-separated auth credentials
    for (raw, needle) <- Seq(
          (s"$BearerWord:$jwt", "eyJhbGci"),
          (s"$BearerWord: $jwt", "eyJhbGci"),
          (s"$BasicWord:$b64", "dXNlcjpw"),
          ("Token:secretVal9988", "secretVal9988"),
          (s"HMAC-SHA256:$hmacCred", "AS+pbf8")
        )
    do
      val out = PaymosRedactor.redact(raw)
      assert(!out.contains(needle), s"Failed to redact colon auth $raw -> $out")
      assert(out.contains(Red))

    // JSON keys and English prose preserved
    assertEquals(PaymosRedactor.redact("""{"token": "value"}"""), """{"token": "value"}""")
    assertEquals(PaymosRedactor.redact("Token: expired"), "Token: expired")
    for prose <- Seq(
          "Token expired",
          "Token revoked",
          "Token refreshed",
          "Token format",
          "Token status",
          "Basic authentication",
          "Bearer credentials"
        )
    do assertEquals(PaymosRedactor.redact(prose), prose)

    // Adjacent schemes & quoted credentials (including rejected Basic quoted run resuming cleanly)
    assertEquals(PaymosRedactor.redact(s"$BearerWord Token secretToken9988"), s"$BearerWord Token $Red")
    assertEquals(PaymosRedactor.redact(s"$BasicWord Token $b64"), s"$BasicWord Token $Red")
    assertEquals(PaymosRedactor.redact(s"""$BearerWord "$jwt""""), s"""$BearerWord "$Red"""")
    assertEquals(PaymosRedactor.redact(s"""$BasicWord "$b64""""), s"""$BasicWord "$Red"""")
    assertEquals(PaymosRedactor.redact(s"""Token "$tok""""), s"""Token "$Red"""")
    assertEquals(PaymosRedactor.redact(s"""HMAC-SHA256 "$hmacCred""""), s"""HMAC-SHA256 "$Red"""")

    val nested = s"""$BasicWord "foo!+$BearerWord+$jwt""""
    val nestedOut = PaymosRedactor.redact(nested)
    assert(!nestedOut.contains(jwt))
    assert(nestedOut.contains(Red))

    // Trailing ellipsis after Basic tokens
    assertEquals(PaymosRedactor.redact(s"Auth failed: $BasicWord dXNlcjpwYXNz..."), s"Auth failed: $BasicWord $Red...")
    assert(!PaymosRedactor.redact(s"""{"m":"$BasicWord dXNlcjpwYXNz.."}""").contains("dXNlcjpwYXNz"))

    // v1=<64-hex>z glued trailing alnum, truncated, mismatched quote, webhook_v1=
    val hex64 = "c" * 64
    assertEquals(PaymosRedactor.redact(s"v1=${hex64}z"), s"v1=${Red}z")
    assertEquals(PaymosRedactor.redact(s"v1=${hex64}t=1700000000"), s"v1=${Red}t=1700000000")
    assertEquals(PaymosRedactor.redact(s"""{"v1":"${hex64}zz"}"""), s"""{"v1":"${Red}zz"}""")
    val jsonHexExtra = PaymosRedactor.redact(s"""{"v1":"${hex64}extra"}""")
    assert(jsonHexExtra.contains(Red) && !jsonHexExtra.contains(hex64))
    assertEquals(PaymosRedactor.redact(jsonHexExtra), jsonHexExtra)
    assertEquals(PaymosRedactor.redact(s"webhook_v1=$hex64"), s"webhook_v1=$Red")
    assertEquals(PaymosRedactor.redact("v1=\"" + hex64), s"""v1="$Red""")
    assertEquals(PaymosRedactor.redact("v1=\"" + hex64 + "'"), s"""v1="$Red'""")

  test("Wave 50 RED-2b: single-= Base64 in JSON/quoted strings with O(N) quote-parity ignoring contractions"):
    val mustRedact = Seq(
      (s"""{"msg":"$AuthHdr: $BasicWord realm=","status":"401"}""", "realm="),
      (s"""{"msg":"$AuthHdr: $BasicWord charset=","x":"1"}""", "charset="),
      (s"""log="$AuthHdr: $BasicWord scope=" status="401"""", "scope="),
      (s"""can't auth: msg="Header: $BasicWord realm=" status="401"""", "realm="),
      (s"""can't auth: msg='Header: $BasicWord realm=' status='401'""", "realm="),
      (s"""<div data="Header: $BasicWord realm=" class="x">""", "realm="),
      (s"""{"a":"\\"$AuthHdr: $BasicWord realm=\\" status=\\"401\\""}""", "realm="),
      (s"""{"path":"C:\\\\","msg":"$AuthHdr: $BasicWord realm=","status":"401"}""", "realm="),
      (s"""msg="foo \\"bar\\" $AuthHdr: $BasicWord realm=" status="401"""", "realm="),
      (s"""$AuthHdr: $BasicWord realm=","status":"401"}""", "realm="),
      (s"""$AuthHdr: $BasicWord realm="}""", "realm="),
      (s"""$AuthHdr: $BasicWord realm=" status="401"""", "realm="),
      (s"""$AuthHdr: $BasicWord realm=""""", "realm="),
      (s"""{"$AuthHdr":"$BasicWord dXNlcg\\u003d\\u003d"}""", "dXNlcg"),
      (s"$BasicWord charset=", "charset="),
      (s"$BasicWord realm==", "realm==")
    )
    for (raw, leaked) <- mustRedact do
      val out = PaymosRedactor.redact(raw)
      assert(out.contains(Red), s"Expected redaction for $raw -> $out")
      assert(!out.contains(leaked), s"Leaked $leaked in $raw -> $out")
      assertEquals(PaymosRedactor.redact(out), out)

    // Genuine RFC 9110 WWW-Authenticate challenges MUST remain preserved
    val mustPreserve = Seq(
      """Basic realm="Paymos"""",
      """Basic realm="Paymos", charset="UTF-8"""",
      """Bearer error="invalid_token"""",
      """{"msg":"WWW-Authenticate: Basic realm=\"Paymos\""}""",
      """{"path":"C:\\","msg":"WWW-Authenticate: Basic realm=\"Paymos\""}""",
      """{"h1":"WWW-Authenticate: Basic realm=\"Paymos\"","h2":"Bearer realm=\"API\""}""",
      """can't auth: WWW-Authenticate: Basic realm='Paymos'""",
      "\"unclosed line 1\nWWW-Authenticate: Basic realm=\"Paymos\"",
      """WWW-Authenticate: Basic realm="Paymos"; WWW-Authenticate: Bearer realm="API""""
    )
    for ok <- mustPreserve do
      assertEquals(PaymosRedactor.redact(ok), ok, s"Should preserve genuine challenge: $ok")

    // Secrets inside preserved WWW-Authenticate realm are STILL redacted
    assertEquals(
      PaymosRedactor.redact("""{"msg":"WWW-Authenticate: Basic realm=\"sk_test_inside_www99\""}"""),
      s"""{"msg":"WWW-Authenticate: Basic realm=\\"$Red\\""}"""
    )

  test("Wave 50 ANSI/C0/C1/NUL splice defense with explicit-only control-secret pre-scrub + scrub + full redact"):
    val jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig123"

    // Leading/interior ANSI and C0/C1/NUL splices
    val ansiPrefix = "s\u001b[0mk_test_supersecret_99"
    assertEquals(PaymosRedactor.redact(ansiPrefix), Red)
    assertEquals(PaymosRedactor.sanitizeForDisplay(ansiPrefix), Red)

    // Interior ANSI splice inside secret with explicit secret passed (must NOT leak tail 'bar'!)
    val ansiTail = "sk_test_foo\u001b[0mbar"
    assertEquals(PaymosRedactor.redact(ansiTail, Seq("sk_test_foo")), Red)
    assertEquals(PaymosRedactor.sanitizeForDisplay(ansiTail, Seq("sk_test_foo")), Red)

    // C0/C1/NUL splices inside auth scheme and JSON-escaped NUL
    val ctrlBearer = s"Be\u0001arer $jwt"
    assert(!PaymosRedactor.redact(ctrlBearer).contains("eyJhbGci"))
    assertEquals(PaymosRedactor.sanitizeForDisplay(ctrlBearer), s"Bearer $Red")

    val c1Splice = "s\u0085k_test_c1_secret_99"
    assertEquals(PaymosRedactor.redact(c1Splice), Red)
    assertEquals(PaymosRedactor.sanitizeForDisplay(c1Splice), Red)

    val nulEscaped = """err s\u0000k_test_leaked_99"""
    assertEquals(PaymosRedactor.redact(nulEscaped), s"err $Red")

    val pctNul = "err s%00k_test_pct_nul_99"
    assertEquals(PaymosRedactor.redact(pctNul), s"err $Red")

    // Explicit caller secret that itself contains a control char is caught by explicit-only pre-scrub
    val ctrlExplicit = "my\u0001opaque_secret_99"
    assertEquals(
      PaymosRedactor.sanitizeForDisplay(s"leak $ctrlExplicit end", Seq(ctrlExplicit)),
      s"leak $Red end"
    )

    // Safe multiline text stays intact under redact()
    assertEquals(PaymosRedactor.redact("line1\nline2"), "line1\nline2")

  test("lone UTF-16 surrogates, surrogate-safe truncation, and ProblemDetails Play Result hardening"):
    assertEquals(PaymosRedactor.scrubControlChars("a\udfff\ud800b"), "ab")
    assertEquals(PaymosRedactor.scrubControlChars("a\ud800b"), "ab")
    assertEquals(PaymosRedactor.scrubControlChars("a\udfffb"), "ab")
    assert(!PaymosRedactor.containsUnpairedSurrogate(PaymosRedactor.scrubControlChars("a\udfff\ud800b")))
    // Valid supplementary UTF-16 surrogate pair (rocket emoji U+1F680) preserved and never split on truncation
    val emoji = "\ud83d\ude80"
    assertEquals(PaymosRedactor.scrubControlChars(s"ok $emoji"), s"ok $emoji")
    val emojiTrunc = PaymosRedactor.redactAndTruncate(s"ok $emoji$emoji$emoji", 7)
    assert(emojiTrunc.length <= 7)
    assert(!PaymosRedactor.containsUnpairedSurrogate(emojiTrunc))

    val symSecret = "sk_test_s3cr3t!@#"
    val trunc = PaymosRedactor.redactAndTruncate(s"prefix $symSecret suffix", 14)
    assert(trunc.length <= 14)
    assert(!trunc.contains(symSecret))
    assert(!trunc.contains("[REDAC") || trunc.contains(Red))

    // Upstream JSON with lone surrogate \ud800 never crashes ProblemDetails parsing
    val surrogateJson =
      """{"type":"about:blank","title":"Bad \ud800","status":400,"detail":"Fail \ud800 input","code":"validation_failed","errors":[{"code":"bad","field":"f\ud800","message":"msg \ud800"}]}"""
    val parsed = PaymosProblemDetails.parseStrict(surrogateJson, Some(400)).getOrElse(fail("Expected parsed ProblemDetails"))
    assert(!PaymosRedactor.containsUnpairedSurrogate(parsed.detail))
    assert(!PaymosRedactor.containsUnpairedSurrogate(parsed.title))

    // ProblemDetails localError re-redacts FieldError against explicit secrets and emits canonical Play Result
    val customSecret = "opaqueCustomSecretValue99"
    val pd = PaymosProblemDetails.localError(
      status = 400,
      code = "validation_failed",
      title = "Bad Request",
      detail = s"Rejected $customSecret",
      errors = Seq(
        PaymosProblemDetails.FieldError("invalid_value", Some(s"field_$customSecret"), s"Bad value $customSecret")
      ),
      activeSecrets = Seq(customSecret)
    )
    val json = pd.toJson
    assert(!json.contains(customSecret))
    assert(json.contains(Red))

    val playResult = pd.toPlayResult(
      extraHeaders = Seq(
        "X-Request-Id" -> "req-123",
        "Content-Type" -> "text/html",
        "Authorization" -> "HMAC-SHA256 pk_test_k:sig"
      )
    )
    assertEquals(playResult.header.status, 400)
    assertEquals(playResult.body.contentType, Some("application/problem+json; charset=utf-8"))
    assertEquals(playResult.header.headers.get("X-Content-Type-Options"), Some("nosniff"))
    assertEquals(playResult.header.headers.get("Cache-Control"), Some("no-store"))
    assertEquals(playResult.header.headers.get("X-Request-Id"), Some("req-123"))
    assert(!playResult.header.headers.contains("Authorization"))

    // HTML upstream error falls back cleanly without leaking HTML or secret
    val liveSecret = "sk_live_" + "Alpha99"
    val fb = PaymosProblemDetails.parseOrFallback(
      502,
      s"<html><body>Upstream leaked $liveSecret</body></html>",
      Seq(liveSecret)
    )
    assertEquals(fb.status, 502)
    assertEquals(fb.code, Some("bad_gateway"))
    assert(!fb.detail.contains("<html>"))
    assert(!fb.detail.contains(liveSecret))

  test("strict O(N) linear scaling under adversarial quote and auth-scheme stress"):
    val adversarial = Seq(
      ("Basic+foo!+" * 8000) + "=\"",
      "Basic+realm=" * 8000,
      ("Token+" * 8000) + "!",
      ("\"" * 50000) + "Basic realm=\"Paymos\"",
      ("\"" * 50001) + "Basic realm=\"Paymos\"",
      (s"""{"msg":"$AuthHdr: $BasicWord realm=","status":"401"}\n""" * 2000),
      ("\u001b]" * 30000) + " s\u0000k_test_unterm_osc_stress",
      ("\u001bP" * 30000) + " s\u0000k_test_unterm_dcs_stress"
    )
    for (sample, idx) <- adversarial.zipWithIndex do
      val t0 = System.nanoTime()
      val out = PaymosRedactor.redact(sample)
      val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
      assert(elapsedMs < 2000L, s"Adversarial sample #$idx took ${elapsedMs}ms (> 2000ms budget)")
      if idx == 3 then assertEquals(out, sample)
      if idx == 4 || idx == 5 then
        assert(out.contains(Red))
        assert(!out.contains("realm="))
      if idx == 6 || idx == 7 then
        assert(out.contains(Red))
        assert(!out.contains("stress"))

  test("[C-1] unterminated ANSI OSC/DCS/PM/APC never blinds redactor or scrubControlChars to EOF"):
    val jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig123"
    val hex32a = "a" * 32
    val hex32b = "b" * 32
    val pocs = Seq(
      ("msg \u001b]0; s\u0000k_test_leaked_99", "leaked_99"),
      ("msg \u001b]0; s\u001b[0mk_test_leaked_99", "leaked_99"),
      (s"msg \u001b]0; Be\u0000arer $jwt", "eyJhbGci"),
      (s"msg \u001b]0; v1=$hex32a\u0000$hex32b", hex32a),
      ("msg \u009d0; s\u0000k_test_c1osc_unterm_99", "c1osc_unterm_99"),
      ("msg \u001bP s\u0000k_test_dcs_unterm_99", "dcs_unterm_99"),
      ("msg \u001b^ s\u0000k_test_pm_unterm_99", "pm_unterm_99"),
      ("msg \u001b_ s\u0000k_test_apc_unterm_99", "apc_unterm_99"),
      ("s\u001b]0;title\u0007k_test_term_osc_99", "term_osc_99"),
      ("s\u001b]0;s\u0000k_test_inside_osc_99\u0007", "inside_osc_99")
    )
    for (raw, needle) <- pocs do
      val redOut = PaymosRedactor.redact(raw)
      assert(redOut.contains(Red), s"[C-1] redact failed on $raw -> $redOut")
      assert(!redOut.contains(needle), s"[C-1] redact leaked $needle in $raw -> $redOut")
      val dispOut = PaymosRedactor.sanitizeForDisplay(raw)
      assert(!dispOut.contains(needle), s"[C-1] sanitizeForDisplay leaked $needle in $raw -> $dispOut")
      assert(!PaymosRedactor.containsControlChar(dispOut), s"[C-1] control char survived in $dispOut")

  test("[C-2] non-CSI/OSC ANSI escape sequences (nF charset, 2-byte ESC, 8-bit C1 CSI/OSC, DCS/PM/APC) leave zero residue"):
    val jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig123"
    val pocs = Seq(
      ("s\u001b(Bk_test_charset_g0_99", "charset_g0_99"),
      ("s\u001b)0k_test_charset_g1_99", "charset_g1_99"),
      ("s\u001b=k_test_keypad_99", "keypad_99"),
      ("s\u009b0mk_test_c1_csi_99", "c1_csi_99"),
      (s"Be\u001b(Barer $jwt", "eyJhbGci"),
      ("s\u001bP123\u001b\\k_test_dcs_99", "dcs_99"),
      ("s\u001b^pm\u001b\\k_test_pm_99", "pm_99"),
      ("s\u001b_apc\u001b\\k_test_apc_99", "apc_99"),
      ("s\u009d0;title\u0007k_test_c1_osc_99", "c1_osc_99"),
      ("s\u001bk_test_bare_esc_99", "bare_esc_99")
    )
    for (raw, needle) <- pocs do
      val redOut = PaymosRedactor.redact(raw)
      assert(redOut.contains(Red), s"[C-2] redact failed on $raw -> $redOut")
      assert(!redOut.contains(needle), s"[C-2] redact leaked $needle in $raw -> $redOut")
      val dispOut = PaymosRedactor.sanitizeForDisplay(raw)
      assert(dispOut.contains(Red), s"[C-2] sanitizeForDisplay failed on $raw -> $dispOut")
      assert(!dispOut.contains(needle), s"[C-2] sanitizeForDisplay leaked $needle in $raw -> $dispOut")
      assert(!dispOut.contains("(") && !dispOut.contains(")"), s"[C-2] ANSI residue left in $dispOut")

  test("[H-2] control-bearing explicitSecrets, ANSI/control splices, and prefix-gluing never leak tails"):
    assertEquals(
      PaymosRedactor.redact("leak my\u001b[0m\nsecret_99 end", Seq("my\nsecret_99")),
      s"leak $Red end"
    )
    assertEquals(
      PaymosRedactor.sanitizeForDisplay("leak my\u001b[0m\nsecret_99 end", Seq("my\nsecret_99")),
      s"leak $Red end"
    )
    assertEquals(
      PaymosRedactor.sanitizeForDisplay("leak my\u001b[0m\u0001secret_99 end", Seq("my\u0001secret_99")),
      s"leak $Red end"
    )
    assertEquals(
      PaymosRedactor.redact("leak my\u0000\nsecret_99 end", Seq("my\nsecret_99")),
      s"leak $Red end"
    )
    assertEquals(
      PaymosRedactor.sanitizeForDisplay("sk_test_PART1\u001b[0mPART2", Seq("sk_test_PART1\u001b[0m")),
      Red
    )
    assertEquals(
      PaymosRedactor.redact("key\u0000sk_test_LEAKED_99"),
      s"key\u0000$Red"
    )
    assertEquals(
      PaymosRedactor.sanitizeForDisplay("key\u0000sk_test_LEAKED_99"),
      s"key$Red"
    )
    assertEquals(
      PaymosRedactor.redact("error\u001b[31msk_test_LEAKED_99\u001b[0m"),
      s"error\u001b[31m$Red\u001b[0m"
    )
    assertEquals(
      PaymosRedactor.sanitizeForDisplay("error\u001b[31msk_test_LEAKED_99\u001b[0m"),
      s"error$Red"
    )
    assertEquals(
      PaymosRedactor.sanitizeForDisplay("error\u001b[31ms\u001b[0mk_test_LEAKED_99"),
      s"error$Red"
    )

  test("[H-3] PaymosJson rejects extreme BigDecimal exponents in <20ms without BigInteger.pow DoS"):
    val t0 = System.nanoTime()
    intercept[PaymosJson.JsonException](PaymosJson.parseObject("""{"status":1e500000000}"""))
    assertEquals(
      PaymosProblemDetails.parseStrict("""{"status":1e500000000,"title":"Bad","detail":"x"}"""),
      None
    )
    assertEquals(PaymosJson.getLong(Map("status" -> BigDecimal("1e500000000")), "status"), None)
    assertEquals(PaymosJson.getLong(Map("status" -> BigDecimal("1e-500000000")), "status"), None)
    val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
    assert(elapsedMs < 20L, s"[H-3] Extreme exponent checks took ${elapsedMs}ms (expected < 20ms)")

    // Valid small scientific-notation integers and zero still work accurately
    assertEquals(PaymosJson.getLong(Map("status" -> BigDecimal("4e2")), "status"), Some(400L))
    assertEquals(PaymosJson.getLong(Map("status" -> BigDecimal("0e500000000")), "status"), Some(0L))
    assertEquals(PaymosJson.getLong(Map("n" -> BigDecimal(Long.MaxValue)), "n"), Some(Long.MaxValue))
    assertEquals(PaymosJson.getLong(Map("n" -> BigDecimal("9223372036854775808")), "n"), None)

  test("[M-1] QuoteParityTracker buckets odd backslash runs (bs >= 3) accurately and handles escaped trailing backslashes"):
    val oddBsPoc = s"""{"a":"\\"path\\":\\"C:\\\\\\\\\\" \\"msg\\":\\"$AuthHdr: $BasicWord realm=\\" ok \\"x\\""}"""
    val out = PaymosRedactor.redact(oddBsPoc)
    assert(out.contains(Red), s"[M-1] Expected redaction for odd-backslash PoC -> $out")
    assert(!out.contains("realm="), s"[M-1] Leaked realm= in odd-backslash PoC -> $out")
    assertEquals(PaymosRedactor.redact(out), out)

    // Genuine challenge whose value ends with an escaped backslash stays preserved
    val validBsChallenge = """{"msg":"WWW-Authenticate: Basic realm=\"C:\\\\\""}"""
    assertEquals(PaymosRedactor.redact(validBsChallenge), validBsChallenge)

  test("[L-4] maskKey never leaks short <=4-character non-prefixed secrets"):
    assertEquals(PaymosRedactor.maskKey("a"), "****")
    assertEquals(PaymosRedactor.maskKey("ab"), "****")
    assertEquals(PaymosRedactor.maskKey("abcd"), "****")
    assertEquals(PaymosRedactor.maskKey("abcde"), "abcd****")
    assertEquals(PaymosRedactor.maskKey("pk_test_12345"), "pk_test_****")

  test("[R2-C1] secrets spliced inside terminated OSC/DCS/SOS/PM/APC redact cleanly with zero leaked suffix"):
    val r2c1Pocs = Seq(
      ("err \u001b]0;sk\u001b[0m_test_IN_TERM_OSC\u0007 end", "IN_TERM_OSC"),
      ("err \u001b]0;sk_test_PART1\u001b[0mPART2\u0007 end", "PART2"),
      ("err \u001b]0;sk\u001b(B_test_IN_TERM_OSC\u0007 end", "IN_TERM_OSC"),
      ("err \u001bPsk_test_IN_DCS\u001b\\ end", "IN_DCS"),
      ("err \u001bPsk\u0000_test_IN_DCS\u001b\\ end", "IN_DCS"),
      ("err \u001bXsk_test_IN_SOS\u001b\\ end", "IN_SOS")
    )
    for (raw, needle) <- r2c1Pocs do
      val redOut = PaymosRedactor.redact(raw)
      assert(redOut.contains(Red), s"[R2-C1] redact failed on $raw -> $redOut")
      assert(!redOut.contains(needle), s"[R2-C1] redact leaked $needle in $raw -> $redOut")
      assert(!redOut.contains("PART1"), s"[R2-C1] redact leaked PART1 in $raw -> $redOut")
      assertEquals(PaymosRedactor.redact(redOut), redOut)
      val dispOut = PaymosRedactor.sanitizeForDisplay(raw)
      assert(!dispOut.contains(needle), s"[R2-C1] sanitizeForDisplay leaked $needle in $raw -> $dispOut")
      assert(!PaymosRedactor.containsControlChar(dispOut), s"[R2-C1] control char left in $dispOut")

  test("[R2-H1] plural possessives (users') preserve outer single-quote parity"):
    val redPos = PaymosRedactor.redact(s"users' msg='$BasicWord realm='x'")
    assert(redPos.contains(Red), s"[R2-H1] Expected redaction -> $redPos")
    assert(!redPos.contains("realm="), s"[R2-H1] Leaked realm= -> $redPos")
    assertEquals(PaymosRedactor.redact(redPos), redPos)

    val redComma = PaymosRedactor.redact(s"users', msg='$BasicWord realm='x'")
    assert(redComma.contains(Red) && !redComma.contains("realm="))

    val keepPos = "users' auth: Basic realm='Paymos'"
    assertEquals(PaymosRedactor.redact(keepPos), keepPos)

    // Closing single quote after 'users' inside an already-open single-quoted string still flips parity
    val keepAfterClosed = "msg='users' auth: Basic realm='Paymos'"
    assertEquals(PaymosRedactor.redact(keepAfterClosed), keepAfterClosed)

  test("[R2-M1] nested triple-escaped challenges preserve while triple-escaped credentials and odd-backslash escapes redact"):
    val nestedPreserved = """{\"h\":\"Basic realm=\\\"Paymos\\\"\"}"""
    assertEquals(PaymosRedactor.redact(nestedPreserved), nestedPreserved)

    val oddBsPoc = s"""{"a":"\\"path\\":\\"C:\\\\\\\\\\" \\"msg\\":\\"$AuthHdr: $BasicWord realm=\\" ok \\"x\\""}"""
    val oddBsOut = PaymosRedactor.redact(oddBsPoc)
    assert(oddBsOut.contains(Red) && !oddBsOut.contains("realm="), s"[R2-M1] oddBs failed -> $oddBsOut")

    val tripleEscCred = """\\\"Auth: """ + BasicWord + """ realm=\\\" ok \\\"x\\\""""
    val tripleOut = PaymosRedactor.redact(tripleEscCred)
    assert(tripleOut.contains(Red) && !tripleOut.contains("realm="), s"[R2-M1] tripleEsc failed -> $tripleOut")
    assertEquals(PaymosRedactor.redact(tripleOut), tripleOut)

  test("[R2-M2] QuoteParityTracker resets line parity ONLY on raw single-byte newlines (not decoded \\n escapes)"):
    val decodedNlPreserved = """{"msg":"line1\nline2"} Basic realm="Paymos""""
    assertEquals(PaymosRedactor.redact(decodedNlPreserved), decodedNlPreserved)

    // Escaped \n inside an unclosed outer JSON string keeps outer quote parity odd so realm= is still redacted
    val decodedNlRedacted = """{"msg":"line1\n""" + AuthHdr + ": " + BasicWord + """ realm=","status":"401"}"""
    val nlOut = PaymosRedactor.redact(decodedNlRedacted)
    assert(nlOut.contains(Red) && !nlOut.contains("realm="), s"[R2-M2] decodedNlRedacted failed -> $nlOut")
