package io.paymos.play

import io.paymos.play.core.{PaymosCatalog, PaymosWebhookVerifier}
import munit.FunSuite
import java.nio.charset.StandardCharsets

final class PaymosWebhookVerifierSuite extends FunSuite:

  private val primary = "whsec_primary_fixture_001"
  private val previous = "whsec_previous_fixture_000"
  private val now = 1700000000L

  private def sampleBody(eventId: String = "evt_unit_1"): Array[Byte] =
    s"""{"event_id":"$eventId","event_type":"invoice.paid","version":1,"occurred_at":$now,"data":{"invoice_id":"inv_1","status":"paid","is_test":true}}"""
      .getBytes(StandardCharsets.UTF_8)

  test("dual-secret rotation and tolerance window 0..86400s (explicitly allowing 0)"):
    val body = sampleBody()
    val sigPrev = PaymosWebhookVerifier.generateHeader(previous, body, now)
    val sigDual = PaymosWebhookVerifier.generateRotatedHeader(primary, previous, body, now)

    val resPrev = PaymosWebhookVerifier.verifyAndParseEnvelope(
      primarySecret = Some(primary),
      previousSecret = Some(previous),
      signatureHeader = Some(sigPrev),
      rawBody = body,
      nowSeconds = now + 120L,
      toleranceSeconds = 300L
    )
    assert(resPrev.valid)
    assertEquals(resPrev.matchedSecretIndex, Some(1))
    assertEquals(resPrev.matchedSignatureIndex, Some(0))
    assertEquals(resPrev.skewSeconds, Some(120L))

    // Tolerance 0 explicitly allowed: exact match passes, 1s skew fails
    assert(
      PaymosWebhookVerifier
        .verify(Some(primary), None, Some(sigDual), body, nowSeconds = now, toleranceSeconds = 0L)
        .valid
    )
    assertEquals(
      PaymosWebhookVerifier
        .verify(Some(primary), None, Some(sigDual), body, nowSeconds = now + 1L, toleranceSeconds = 0L)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.TimestampSkew)
    )

    // Tolerance 86400 allowed; -1 and 86401 rejected
    assert(
      PaymosWebhookVerifier
        .verify(Some(primary), None, Some(sigDual), body, nowSeconds = now + 86400L, toleranceSeconds = 86400L)
        .valid
    )
    assertEquals(
      PaymosWebhookVerifier
        .verify(Some(primary), None, Some(sigDual), body, nowSeconds = now, toleranceSeconds = -1L)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.InvalidTolerance)
    )
    assertEquals(
      PaymosWebhookVerifier
        .verify(Some(primary), None, Some(sigDual), body, nowSeconds = now, toleranceSeconds = 86401L)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.InvalidTolerance)
    )

  test("zero secret-presence/timing oracle order and dummy-HMAC non-acceptance"):
    val body = sampleBody("evt_oracle")
    val staleHdr = PaymosWebhookVerifier.generateHeader(primary, body, now - 1000L)
    val freshHdr = PaymosWebhookVerifier.generateHeader(primary, body, now)

    // Oversized body and skew are rejected BEFORE secret check
    assertEquals(
      PaymosWebhookVerifier
        .verify(None, None, Some(freshHdr), body, nowSeconds = now, toleranceSeconds = 300L, maxBodyBytes = 16)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.PayloadTooLarge)
    )
    assertEquals(
      PaymosWebhookVerifier
        .verify(None, None, Some(staleHdr), body, nowSeconds = now, toleranceSeconds = 300L)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.TimestampSkew)
    )
    assertEquals(
      PaymosWebhookVerifier
        .verify(None, None, Some("malformed"), body, nowSeconds = now, toleranceSeconds = 300L)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.MalformedHeader)
    )

    // Even a header signed with the exact internal dummy key MUST FAIL when secret is None or invalid
    val dummyKey = "whsec_dummy_constant_work_padding_key"
    val forgedWithDummy = PaymosWebhookVerifier.generateHeader(dummyKey, body, now)
    val resNone = PaymosWebhookVerifier.verify(None, None, Some(forgedWithDummy), body, nowSeconds = now)
    assert(!resNone.valid)
    assertEquals(resNone.reason, Some(PaymosWebhookVerifier.FailureReason.InvalidSecret))

    val resBadSecret =
      PaymosWebhookVerifier.verify(Some("pk_test_not_whsec"), None, Some(forgedWithDummy), body, nowSeconds = now)
    assert(!resBadSecret.valid)
    assertEquals(resBadSecret.reason, Some(PaymosWebhookVerifier.FailureReason.InvalidSecret))

    // Valid primary + invalid previousSecret fails closed uniformly
    val resBadPrev = PaymosWebhookVerifier.verify(
      Some(primary),
      Some("pk_test_invalid_prev"),
      Some(freshHdr),
      body,
      nowSeconds = now
    )
    assert(!resBadPrev.valid)
    assertEquals(resBadPrev.reason, Some(PaymosWebhookVerifier.FailureReason.InvalidSecret))

  test("exact 1 MiB payload ceiling (1048576 allowed, 1048577 rejected)"):
    val body1MiB = Array.fill[Byte](PaymosCatalog.MaxWebhookPayloadBytes)('a'.toByte)
    val hdr1MiB = PaymosWebhookVerifier.generateHeader(primary, body1MiB, now)
    assert(PaymosWebhookVerifier.verify(Some(primary), None, Some(hdr1MiB), body1MiB, nowSeconds = now).valid)

    val bodyOver = Array.fill[Byte](PaymosCatalog.MaxWebhookPayloadBytes + 1)('a'.toByte)
    intercept[IllegalArgumentException](PaymosWebhookVerifier.generateHeader(primary, bodyOver, now))
    assertEquals(
      PaymosWebhookVerifier.verify(Some(primary), None, Some(hdr1MiB), bodyOver, nowSeconds = now).reason,
      Some(PaymosWebhookVerifier.FailureReason.PayloadTooLarge)
    )

  test("strict X-Webhook-Signature syntax, RFC 9110 headers, alias and duplicate rejection"):
    val body = sampleBody()
    val validSig = PaymosWebhookVerifier.generateHeader(primary, body, now)
    val hexOnly = validSig.substring(validSig.indexOf("v1=") + 3)

    // Syntax rejections: t=0, leading zero t, uppercase hex, >16 v1s, unknown key, duplicate t
    val badHeaders = Seq(
      s"t=0,v1=$hexOnly",
      s"t=01700000000,v1=$hexOnly",
      s"t=$now,v1=${hexOnly.toUpperCase}",
      s"t=$now,t=$now,v1=$hexOnly",
      s"t=$now,v2=$hexOnly",
      s"t=$now," + (1 to 17).map(_ => s"v1=$hexOnly").mkString(",")
    )
    for bad <- badHeaders do
      assert(!PaymosWebhookVerifier.isValidSignatureHeaderSyntax(bad), s"Expected syntax reject: $bad")
      assertEquals(
        PaymosWebhookVerifier.verify(Some(primary), None, Some(bad), body, nowSeconds = now).reason,
        Some(PaymosWebhookVerifier.FailureReason.MalformedHeader)
      )

    // RFC 9110 header extraction: legacy alias, duplicate X-Webhook-Signature, bad header name
    val legacyHeader = "X-" + "Paymos-Signature"
    assertEquals(
      PaymosWebhookVerifier.inspectSignatureHeaders(Seq(legacyHeader -> validSig)).left.map(_._1),
      Left(PaymosWebhookVerifier.FailureReason.ForbiddenHeaderAlias)
    )
    assertEquals(
      PaymosWebhookVerifier
        .inspectSignatureHeaders(Seq("X-Webhook-Signature" -> validSig, legacyHeader -> validSig))
        .left
        .map(_._1),
      Left(PaymosWebhookVerifier.FailureReason.ForbiddenHeaderAlias)
    )
    assertEquals(
      PaymosWebhookVerifier
        .inspectSignatureHeaders(Seq("X-Webhook-Signature" -> validSig, "x-webhook-signature" -> validSig))
        .left
        .map(_._1),
      Left(PaymosWebhookVerifier.FailureReason.DuplicateSignatureHeader)
    )
    assertEquals(
      PaymosWebhookVerifier.inspectSignatureHeaders(Seq("Bad Header" -> "1")).left.map(_._1),
      Left(PaymosWebhookVerifier.FailureReason.InvalidHeaderName)
    )

  test("strict JSON envelope validation rejects duplicate keys, depth > 32, lone surrogates, and invalid UTF-8"):
    val dupJson =
      s"""{"event_id":"evt_1","event_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":$now,"data":{}}"""
    val dupBytes = dupJson.getBytes(StandardCharsets.UTF_8)
    val dupSig = PaymosWebhookVerifier.generateHeader(primary, dupBytes, now)
    assertEquals(
      PaymosWebhookVerifier
        .verifyAndParseEnvelope(Some(primary), None, Some(dupSig), dupBytes, nowSeconds = now)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.InvalidEnvelope)
    )

    val deepJson =
      s"""{"event_id":"evt_d","event_type":"invoice.paid","version":1,"occurred_at":$now,"data":${"{\"a\":" * 34}1${"}" * 34}}"""
    val deepBytes = deepJson.getBytes(StandardCharsets.UTF_8)
    val deepSig = PaymosWebhookVerifier.generateHeader(primary, deepBytes, now)
    assertEquals(
      PaymosWebhookVerifier
        .verifyAndParseEnvelope(Some(primary), None, Some(deepSig), deepBytes, nowSeconds = now)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.InvalidEnvelope)
    )

    val surrogateJson =
      s"""{"event_id":"evt_s","event_type":"invoice.paid","version":1,"occurred_at":$now,"data":{"note":"\\ud800"}}"""
    val surBytes = surrogateJson.getBytes(StandardCharsets.UTF_8)
    val surSig = PaymosWebhookVerifier.generateHeader(primary, surBytes, now)
    assertEquals(
      PaymosWebhookVerifier
        .verifyAndParseEnvelope(Some(primary), None, Some(surSig), surBytes, nowSeconds = now)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.InvalidEnvelope)
    )

    val badUtf8 = Array[Byte](0xff.toByte, 0xfe.toByte, 0x00)
    val badUtf8Sig = PaymosWebhookVerifier.generateHeader(primary, badUtf8, now)
    assertEquals(
      PaymosWebhookVerifier
        .verifyAndParseEnvelope(Some(primary), None, Some(badUtf8Sig), badUtf8, nowSeconds = now)
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.InvalidEnvelope)
    )

    // UTF-8 BOM prefix is stripped cleanly after signature verification over exact raw bytes
    val bomBody = Array[Byte](0xef.toByte, 0xbb.toByte, 0xbf.toByte) ++ sampleBody("evt_bom_1")
    val bomSig = PaymosWebhookVerifier.generateHeader(primary, bomBody, now)
    val bomRes = PaymosWebhookVerifier.verifyAndParseEnvelope(Some(primary), None, Some(bomSig), bomBody, nowSeconds = now)
    assert(bomRes.valid)
    assertEquals(bomRes.event.map(_.eventId), Some("evt_bom_1"))

  test("[L-1][L-3] previousSecret = Some(\"\") fails closed, verifyString validates maxBodyBytes < 1 first, requireKnownEventType enforced"):
    val body = sampleBody("evt_l3_1")
    val validSig = PaymosWebhookVerifier.generateHeader(primary, body, now)

    // [L-3a] Empty previousSecret = Some("") fails closed uniformly (consistent with PaymosConfig)
    val emptyPrevRes = PaymosWebhookVerifier.verify(
      primarySecret = Some(primary),
      previousSecret = Some(""),
      signatureHeader = Some(validSig),
      rawBody = body,
      nowSeconds = now
    )
    assert(!emptyPrevRes.valid)
    assertEquals(emptyPrevRes.reason, Some(PaymosWebhookVerifier.FailureReason.InvalidSecret))

    // [L-3b] verifyString checks maxBodyBytes < 1 BEFORE rawBody.length > maxBodyBytes
    for badMax <- Seq(0, -1, -100) do
      val badMaxRes = PaymosWebhookVerifier.verifyString(
        primarySecret = Some(primary),
        previousSecret = None,
        signatureHeader = Some(validSig),
        rawBody = "hello",
        nowSeconds = now,
        maxBodyBytes = badMax
      )
      assert(!badMaxRes.valid)
      assertEquals(badMaxRes.reason, Some(PaymosWebhookVerifier.FailureReason.InvalidPayload))

    // [L-1] verifyAndParseEnvelope reuses parsed event and enforces requireKnownEventType
    val unknownTypeBody =
      s"""{"event_id":"evt_unknown_1","event_type":"custom.unknown","version":1,"occurred_at":$now,"data":{}}"""
        .getBytes(StandardCharsets.UTF_8)
    val unknownSig = PaymosWebhookVerifier.generateHeader(primary, unknownTypeBody, now)
    assert(
      PaymosWebhookVerifier
        .verifyAndParseEnvelope(
          Some(primary),
          None,
          Some(unknownSig),
          unknownTypeBody,
          nowSeconds = now,
          requireKnownEventType = false
        )
        .valid
    )
    assertEquals(
      PaymosWebhookVerifier
        .verifyAndParseEnvelope(
          Some(primary),
          None,
          Some(unknownSig),
          unknownTypeBody,
          nowSeconds = now,
          requireKnownEventType = true
        )
        .reason,
      Some(PaymosWebhookVerifier.FailureReason.InvalidEnvelope)
    )

  test("inferWebhookSecretIsTest and verifyWithMatchedSecret track explicit secret prefixes and conflicts"):
    assertEquals(PaymosWebhookVerifier.inferWebhookSecretIsTest("whsec_live_abc123"), Some(false))
    assertEquals(PaymosWebhookVerifier.inferWebhookSecretIsTest("whsec_test_abc123"), Some(true))
    assertEquals(PaymosWebhookVerifier.inferWebhookSecretIsTest("whsec_generic_abc123"), None)
    assertEquals(PaymosWebhookVerifier.inferWebhookSecretIsTest("whsec_LIVE_abc123"), None)
    assertEquals(PaymosWebhookVerifier.inferWebhookSecretIsTest("pk_live_not_whsec"), None)
    assertEquals(PaymosWebhookVerifier.inferWebhookSecretIsTest(null), None)

    val body = sampleBody("evt_env_verify_1")
    val liveSecret = "whsec_live_primary_001"
    val testSecret = "whsec_test_rotated_002"
    val genericSecret = "whsec_generic_003"

    // 1. Live primary secret -> matchedSecretIsTest = Some(false)
    val sigLive = PaymosWebhookVerifier.generateHeader(liveSecret, body, now)
    val resLive = PaymosWebhookVerifier.verifyWithMatchedSecret(
      primarySecret = Some(liveSecret),
      previousSecret = Some(genericSecret),
      signatureHeader = Some(sigLive),
      rawBody = body,
      nowSeconds = now
    )
    assert(resLive.result.valid)
    assertEquals(resLive.result.matchedSecretIndex, Some(0))
    assertEquals(resLive.matchedSecretIsTest, Some(false))
    assertEquals(resLive.environmentConflict, false)

    // 2. Rotated previous test secret -> matchedSecretIsTest = Some(true)
    val sigTest = PaymosWebhookVerifier.generateHeader(testSecret, body, now)
    val resTest = PaymosWebhookVerifier.verifyWithMatchedSecret(
      primarySecret = Some(genericSecret),
      previousSecret = Some(testSecret),
      signatureHeader = Some(sigTest),
      rawBody = body,
      nowSeconds = now
    )
    assert(resTest.result.valid)
    assertEquals(resTest.result.matchedSecretIndex, Some(1))
    assertEquals(resTest.matchedSecretIsTest, Some(true))
    assertEquals(resTest.environmentConflict, false)

    // 3. Generic unprefixed secret -> matchedSecretIsTest = None
    val sigGeneric = PaymosWebhookVerifier.generateHeader(genericSecret, body, now)
    val resGeneric = PaymosWebhookVerifier.verifyWithMatchedSecret(
      primarySecret = Some(genericSecret),
      previousSecret = Some(genericSecret),
      signatureHeader = Some(sigGeneric),
      rawBody = body,
      nowSeconds = now
    )
    assert(resGeneric.result.valid)
    assertEquals(resGeneric.result.matchedSecretIndex, Some(0))
    assertEquals(resGeneric.matchedSecretIsTest, None)
    assertEquals(resGeneric.environmentConflict, false)

    // 4. Dual-environment rotated header matching both whsec_live_* and whsec_test_* flags environmentConflict
    val sigDualConflict = PaymosWebhookVerifier.generateRotatedHeader(liveSecret, testSecret, body, now)
    val resConflict = PaymosWebhookVerifier.verifyWithMatchedSecret(
      primarySecret = Some(liveSecret),
      previousSecret = Some(testSecret),
      signatureHeader = Some(sigDualConflict),
      rawBody = body,
      nowSeconds = now
    )
    assert(resConflict.result.valid)
    assertEquals(resConflict.matchedSecretIsTest, None)
    assertEquals(resConflict.environmentConflict, true)

    // 5. Invalid signature returns None and environmentConflict = false
    val resFail = PaymosWebhookVerifier.verifyWithMatchedSecret(
      primarySecret = Some(liveSecret),
      previousSecret = None,
      signatureHeader = Some(sigTest),
      rawBody = body,
      nowSeconds = now
    )
    assert(!resFail.result.valid)
    assertEquals(resFail.matchedSecretIsTest, None)
    assertEquals(resFail.environmentConflict, false)
