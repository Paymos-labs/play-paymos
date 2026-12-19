package io.paymos.play

import io.paymos.play.core.{PaymosCheckoutUrlValidator, PaymosRedactor, PaymosSigner}
import munit.FunSuite

final class PaymosSignerSuite extends FunSuite:

  private val pkTest = "pk_test_demo_001"
  private val skTest = "sk_test_demo_secret_001"
  private val pkLive = "pk_live_demo_001"
  private val skLive = "sk_live_" + "demo_001"
  private val rkTest = "rk_test_demo_001"
  private val rkLive = "rk_live_demo_001"
  private val ts = 1700000000L

  test("SignedRequest.toString never leaks signature, authorization, or API secret"):
    val signed = PaymosSigner.signRequest(
      apiKey = pkTest,
      apiSecret = skTest,
      method = "GET",
      path = "/v1/invoices",
      timestampSeconds = ts
    )
    val rendered = signed.toString
    assert(!rendered.contains(signed.signature))
    assert(!rendered.contains(skTest))
    assert(!rendered.contains(pkTest))
    assert(rendered.contains(PaymosRedactor.Redacted))

  test("route/role/environment enforcement across raw and 6-pass percent-decoded paths"):
    // Unsigned /v1/time* MUST NOT be signed (raw or percent-encoded)
    for timePath <- Seq("/v1/time", "/v1/time/", "/v1/%74ime", "/v1/%2574ime", "/v1/%252525252574ime") do
      assert(PaymosSigner.isUnsignedRoute(timePath), s"Expected unsigned route: $timePath")
      intercept[IllegalArgumentException](
        PaymosSigner.signRequest(pkTest, skTest, "GET", timePath, timestampSeconds = ts)
      )

    // > 6 percent-decode passes fails closed
    val nested7 = "/v1/%2525252525252574ime"
    intercept[IllegalArgumentException](PaymosCheckoutUrlValidator.validateApiPath(nested7))
    intercept[IllegalArgumentException](
      PaymosSigner.signRequest(pkTest, skTest, "GET", nested7, timestampSeconds = ts)
    )

    // Matrix parameters ';' (raw or percent-encoded) fail closed
    for matrixPath <- Seq("/v1/invoices;role=admin", "/v1/invoices%3brole=admin", "/v1/time;a=1") do
      intercept[IllegalArgumentException](PaymosCheckoutUrlValidator.validateApiPath(matrixPath))
      intercept[IllegalArgumentException](
        PaymosSigner.signRequest(pkTest, skTest, "GET", matrixPath, timestampSeconds = ts)
      )

    // Widget key wgt_* and live/test environment mismatches rejected
    intercept[IllegalArgumentException](
      PaymosSigner.signRequest("wgt_public_key_1", skTest, "GET", "/v1/invoices", timestampSeconds = ts)
    )
    intercept[IllegalArgumentException](
      PaymosSigner.signRequest(pkLive, skTest, "GET", "/v1/invoices", timestampSeconds = ts)
    )
    intercept[IllegalArgumentException](
      PaymosSigner.signRequest(pkTest, skLive, "GET", "/v1/invoices", timestampSeconds = ts)
    )

    // Payment vs Payout route separation
    assert(PaymosSigner.signRequest(pkTest, skTest, "GET", "/v1/invoices", timestampSeconds = ts).signature.nonEmpty)
    assert(PaymosSigner.signRequest(pkLive, skLive, "GET", "/v1/refunds", timestampSeconds = ts).signature.nonEmpty)
    assert(PaymosSigner.signRequest(rkTest, skTest, "GET", "/v1/balances", timestampSeconds = ts).signature.nonEmpty)
    assert(PaymosSigner.signRequest(rkLive, skLive, "GET", "/v1/withdrawals", timestampSeconds = ts).signature.nonEmpty)

    intercept[IllegalArgumentException](
      PaymosSigner.signRequest(rkTest, skTest, "GET", "/v1/invoices", timestampSeconds = ts)
    )
    intercept[IllegalArgumentException](
      PaymosSigner.signRequest(pkTest, skTest, "GET", "/v1/balances", timestampSeconds = ts)
    )
    intercept[IllegalArgumentException](
      PaymosSigner.signRequest(pkTest, skTest, "GET", "/v1/withdrawals", timestampSeconds = ts)
    )

    // /v1/sandbox/balances -> rk_test_* ONLY; unrecognized /v1/sandbox/* fails closed
    assert(
      PaymosSigner.signRequest(rkTest, skTest, "GET", "/v1/sandbox/balances", timestampSeconds = ts).signature.nonEmpty
    )
    assert(
      PaymosSigner.signRequest(rkTest, skTest, "GET", "/v1/%73andbox/balances", timestampSeconds = ts).signature.nonEmpty
    )
    assert(
      PaymosSigner
        .signRequest(pkTest, skTest, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", timestampSeconds = ts)
        .signature
        .nonEmpty
    )
    for badCombo <- Seq(
          (pkTest, skTest, "/v1/sandbox/balances"),
          (pkLive, skLive, "/v1/sandbox/balances"),
          (rkLive, skLive, "/v1/sandbox/balances"),
          (pkLive, skLive, "/v1/sandbox/invoices/inv_1/simulate-payment"),
          (rkTest, skTest, "/v1/sandbox/invoices/inv_1/simulate-payment"),
          (pkTest, skTest, "/v1/sandbox/withdrawals/wdr_1/simulate-completion"),
          (rkTest, skTest, "/v1/sandbox"),
          (rkTest, skTest, "/v1/sandbox/unknown"),
          (pkTest, skTest, "/v1/%73andbox/admin")
        )
    do
      intercept[IllegalArgumentException](
        PaymosSigner.signRequest(badCombo._1, badCombo._2, "POST", badCombo._3, timestampSeconds = ts)
      )

  test("foreign anchored credential prefixes and active secrets rejected in path and query; English IDs allowed"):
    for goodId <- Seq("inv_orders_live_1", "inv_desk_live_1", "inv_work_test_1") do
      val signed = PaymosSigner.signRequest(pkTest, skTest, "GET", s"/v1/invoices/$goodId", timestampSeconds = ts)
      assert(signed.authorization.startsWith(s"HMAC-SHA256 $pkTest:"))

    for badPath <- Seq(
          "/v1/invoices/" + "sk_" + "live_other",
          "/v1/invoices/%73k_live_other",
          "/v1/invoices/inv_sk_" + "live_x",
          "/v1/invoices/whsec_other",
          "/v1/invoices/wgt_other",
          s"/v1/invoices/$skTest"
        )
    do
      intercept[IllegalArgumentException](
        PaymosSigner.signRequest(pkTest, skTest, "GET", badPath, timestampSeconds = ts)
      )

    intercept[IllegalArgumentException](
      PaymosSigner.signRequest(
        pkTest,
        skTest,
        "GET",
        "/v1/invoices",
        queryParams = Seq("cursor" -> skTest),
        timestampSeconds = ts
      )
    )
    intercept[IllegalArgumentException](
      PaymosSigner.signRequest(
        pkTest,
        skTest,
        "GET",
        "/v1/invoices",
        queryParams = Seq("cursor" -> "whsec_leak_1"),
        timestampSeconds = ts
      )
    )

  test("RFC 3986 encode-before-sort query canonicalization rejects malformed inputs"):
    // '%2F' sorts BEFORE '0' in ASCII ('%' = 0x25, '0' = 0x30), whereas '/' (0x2F) < '0' too;
    // 'a~b' vs 'a_b' vs 'a/b' verifies exact encode-before-sort order:
    val q = PaymosSigner.buildQuery(Seq("k" -> "a~b", "k" -> "a/b", "k" -> "a b"))
    assertEquals(q, "?k=a%20b&k=a%2Fb&k=a~b")
    assertEquals(PaymosSigner.canonicalizeQuery("?b=2&a=1"), "?a=1&b=2")
    assertEquals(PaymosSigner.canonicalizeQuery(""), "")

    for bad <- Seq("?", "??a=1", "?a=1#frag", "?a=1&b=c=d", "?a=%ZZ", "?a=%00") do
      intercept[IllegalArgumentException](PaymosSigner.canonicalizeQuery(bad))
