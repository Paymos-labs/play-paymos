package io.paymos.play

import io.paymos.play.core.{
  PaymosCatalog,
  PaymosCheckoutUrlValidator,
  PaymosJson,
  PaymosProblemDetails,
  PaymosSigner,
  PaymosWebhookVerifier
}
import munit.FunSuite
import java.nio.charset.StandardCharsets

final class ConformanceVectorsSuite extends FunSuite:

  private lazy val contract: Map[String, Any] =
    val stream = getClass.getResourceAsStream("/contract.json")
    assert(stream != null, "Pinned src/test/resources/contract.json must be on the test classpath.")
    try
      val text = new String(stream.readAllBytes(), StandardCharsets.UTF_8)
      PaymosJson.parseObject(text)
    finally stream.close()

  private lazy val vectors: Map[String, Any] =
    PaymosJson.getObject(contract, "vectors").getOrElse(fail("Missing vectors object in contract.json"))

  test("contract schema, canonical base URL, and HTTP error categories match PaymosCatalog"):
    assertEquals(PaymosJson.getLong(contract, "schema"), Some(1L))
    assertEquals(PaymosJson.getString(contract, "base_url"), Some(PaymosCatalog.ApiBaseUrl))
    val errMap = PaymosJson.getObject(contract, "errors").getOrElse(fail("Missing errors map"))
    for (statusKey, expectedCat) <- errMap do
      assertEquals(PaymosCatalog.httpErrorCategory(statusKey.toInt), Some(expectedCat.toString))

  test("vector 1: post_signing matches exact pinned HMAC-SHA256 Base64 signature"):
    val vec = PaymosJson.getObject(vectors, "post_signing").get
    val apiKey = PaymosJson.getString(vec, "api_key").get
    val apiSecret = PaymosJson.getString(vec, "api_secret").get
    val ts = PaymosJson.getString(vec, "timestamp").get.toLong
    val method = PaymosJson.getString(vec, "method").get
    val path = PaymosJson.getString(vec, "path").get
    val query = PaymosJson.getString(vec, "query").get
    val body = PaymosJson.getString(vec, "body").get
    val expectedHash = PaymosJson.getString(vec, "body_sha256").get
    val expectedSig = PaymosJson.getString(vec, "signature").get
    val expectedAuth = PaymosJson.getString(vec, "authorization").get

    assertEquals(expectedSig, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")

    val signed = PaymosSigner.signRequestRawQuery(
      apiKey = apiKey,
      apiSecret = apiSecret,
      method = method,
      path = path,
      rawQuery = query,
      body = body,
      timestampSeconds = ts
    )
    assertEquals(signed.bodyHash, expectedHash)
    assertEquals(signed.signature, expectedSig)
    assertEquals(signed.authorization, expectedAuth)
    assertEquals(signed.headers(PaymosCatalog.AuthorizationHeader), expectedAuth)
    assertEquals(signed.headers(PaymosCatalog.RequestTimestampHeader), "1700000000")

  test("vector 2: post_empty_body_signing uses empty string bodyHash (never sha256 of empty)"):
    val vec = PaymosJson.getObject(vectors, "post_empty_body_signing").get
    val apiKey = PaymosJson.getString(vec, "api_key").get
    val apiSecret = PaymosJson.getString(vec, "api_secret").get
    val ts = PaymosJson.getString(vec, "timestamp").get.toLong
    val method = PaymosJson.getString(vec, "method").get
    val path = PaymosJson.getString(vec, "path").get
    val body = PaymosJson.getString(vec, "body").get
    val expectedHash = PaymosJson.getString(vec, "body_sha256").get
    val expectedSig = PaymosJson.getString(vec, "signature").get
    val expectedAuth = PaymosJson.getString(vec, "authorization").get

    assertEquals(expectedHash, "")
    assertEquals(expectedSig, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")

    val signed = PaymosSigner.signRequestRawQuery(
      apiKey = apiKey,
      apiSecret = apiSecret,
      method = method,
      path = path,
      rawQuery = "",
      body = body,
      timestampSeconds = ts
    )
    assertEquals(signed.bodyHash, "")
    assert(signed.stringToSign.endsWith("\n"), "Body-less canonical string must end with trailing newline")
    assertEquals(signed.signature, expectedSig)
    assertEquals(signed.authorization, expectedAuth)

  test("vector 3: get_query_signing canonicalizes RFC 3986 encode-before-sort query"):
    val vec = PaymosJson.getObject(vectors, "get_query_signing").get
    val apiKey = PaymosJson.getString(vec, "api_key").get
    val apiSecret = PaymosJson.getString(vec, "api_secret").get
    val ts = PaymosJson.getString(vec, "timestamp").get.toLong
    val method = PaymosJson.getString(vec, "method").get
    val path = PaymosJson.getString(vec, "path").get
    val expectedQuery = PaymosJson.getString(vec, "query").get
    val expectedSig = PaymosJson.getString(vec, "signature").get

    assertEquals(expectedSig, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")

    val builtQuery = PaymosSigner.buildQuery(
      Seq(
        "status" -> "paid_over",
        "project_id" -> "prj/a",
        "limit" -> "50",
        "status" -> "paid"
      )
    )
    assertEquals(builtQuery, expectedQuery)

    val signed = PaymosSigner.signRequest(
      apiKey = apiKey,
      apiSecret = apiSecret,
      method = method,
      path = path,
      queryParams = Seq(
        "status" -> "paid_over",
        "project_id" -> "prj/a",
        "limit" -> "50",
        "status" -> "paid"
      ),
      timestampSeconds = ts
    )
    assertEquals(signed.bodyHash, "")
    assertEquals(signed.signature, expectedSig)

  test("vector 4: webhook multi-v1 rotation header verifies in constant time"):
    val vec = PaymosJson.getObject(vectors, "webhook").get
    val secret = PaymosJson.getString(vec, "secret").get
    val now = PaymosJson.getLong(vec, "now").get
    val tolerance = PaymosJson.getLong(vec, "tolerance_seconds").get
    val rawBody = PaymosJson.getString(vec, "raw_body").get
    val expectedSig = PaymosJson.getString(vec, "signature").get
    val header = PaymosJson.getString(vec, "header").get

    assertEquals(expectedSig, "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b")

    val res = PaymosWebhookVerifier.verifyAndParseEnvelope(
      primarySecret = Some(secret),
      previousSecret = None,
      signatureHeader = Some(header),
      rawBody = rawBody.getBytes(StandardCharsets.UTF_8),
      nowSeconds = now,
      toleranceSeconds = tolerance,
      requireKnownEventType = true
    )
    assert(res.valid, s"Expected valid webhook vector, got: $res")
    assertEquals(res.matchedSecretIndex, Some(0))
    assertEquals(res.matchedSignatureIndex, Some(1))
    assertEquals(res.event.map(_.eventId), Some("evt_123"))
    assertEquals(res.event.map(_.eventType), Some("invoice.paid"))
    assertEquals(res.event.map(_.version), Some(1))

  test("vectors 5-20: all 16 TON webhook vectors (raw, friendly, v1, v2) verify and match expectations"):
    val tonObj = PaymosJson.getObject(vectors, "ton_webhooks").get
    val secret = PaymosJson.getString(tonObj, "secret").get
    val now = PaymosJson.getLong(tonObj, "now").get
    val tonVectors = PaymosJson.getArray(tonObj, "vectors").get
    assertEquals(tonVectors.length, 16)

    for item <- tonVectors do
      val vec = item.asInstanceOf[Map[String, Any]]
      val name = PaymosJson.getString(vec, "name").get
      val expectedEventId = PaymosJson.getString(vec, "event_id").get
      val expectedEventType = PaymosJson.getString(vec, "event_type").get
      val expectedVersion = PaymosJson.getLong(vec, "version").get.toInt
      val header = PaymosJson.getString(vec, "header").get
      val rawBody = PaymosJson.getString(vec, "raw_body").get
      val expects = PaymosJson.getArray(vec, "expect").get

      val res = PaymosWebhookVerifier.verifyAndParseEnvelope(
        primarySecret = Some(secret),
        previousSecret = None,
        signatureHeader = Some(header),
        rawBody = rawBody.getBytes(StandardCharsets.UTF_8),
        nowSeconds = now,
        toleranceSeconds = 300L,
        requireKnownEventType = true
      )
      assert(res.valid, s"TON vector $name failed verification: $res")
      val ev = res.event.getOrElse(fail(s"TON vector $name missing parsed event"))
      assertEquals(ev.eventId, expectedEventId, s"TON vector $name event_id")
      assertEquals(ev.eventType, expectedEventType, s"TON vector $name event_type")
      assertEquals(ev.version, expectedVersion, s"TON vector $name version")

      for expItem <- expects do
        val expMap = expItem.asInstanceOf[Map[String, Any]]
        val path = PaymosJson.getArray(expMap, "path").get.map(_.toString)
        val expectedValue = expMap("value")
        val actual = resolvePath(ev.data, path)
        assertEquals(actual, expectedValue, s"TON vector $name path ${path.mkString(".")}")

  test("problem_details flat and multi conformance vectors parse strictly"):
    val pdObj = PaymosJson.getObject(vectors, "problem_details").get
    val flatMap = PaymosJson.getObject(pdObj, "flat").get
    val multiMap = PaymosJson.getObject(pdObj, "multi").get

    val flat = PaymosProblemDetails.parseStrictMap(flatMap, Some(409)).getOrElse(fail("flat PD failed"))
    assertEquals(flat.typeUri, "about:blank")
    assertEquals(flat.status, 409)
    assertEquals(flat.code, Some("conflict"))
    assertEquals(flat.field, Some("client_request_id"))
    assert(flat.errors.isEmpty)

    val multi = PaymosProblemDetails.parseStrictMap(multiMap, Some(400)).getOrElse(fail("multi PD failed"))
    assertEquals(multi.typeUri, "about:blank")
    assertEquals(multi.status, 400)
    assertEquals(multi.code, Some("validation_failed"))
    assertEquals(multi.errors.length, 1)
    val firstFieldErr = multi.errors.headOption.getOrElse(fail("Missing first field error"))
    assertEquals(firstFieldErr.code, "field_required")
    assertEquals(firstFieldErr.field, Some("address"))
    assertEquals(firstFieldErr.message, "Required.")

  test("invoice product response payment_url vectors pass strict Hosted Checkout URL allowlist"):
    val invObj = PaymosJson.getObject(vectors, "invoices").get
    for key <- Seq("create_single_product", "create_multi_product", "legacy_without_products", "null_products") do
      val entry = PaymosJson.getObject(invObj, key).get
      val resp = PaymosJson.getObject(entry, "response").get
      val paymentUrl = PaymosJson.getString(resp, "payment_url").get
      val statusWire = PaymosJson.getString(resp, "status").get
      assert(PaymosCheckoutUrlValidator.isValidCheckoutUrl(paymentUrl), s"Expected valid payment_url: $paymentUrl")
      assertEquals(PaymosCatalog.InvoiceStatus.fromWireValue(statusWire), Some(PaymosCatalog.InvoiceStatus.AwaitingClient))

  private def resolvePath(root: Map[String, Any], path: Vector[String]): Any =
    var current: Any = root
    for seg <- path do
      current = current match
        case m: Map[?, ?] =>
          m.asInstanceOf[Map[String, Any]].getOrElse(seg, fail(s"Missing key '$seg' in path ${path.mkString(".")}"))
        case other => fail(s"Expected map at '$seg', got $other")
    current
