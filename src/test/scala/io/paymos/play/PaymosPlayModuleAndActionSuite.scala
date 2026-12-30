package io.paymos.play

import io.paymos.play.core.{PaymosJson, PaymosProblemDetails, PaymosRedactor, PaymosWebhookVerifier}
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import munit.FunSuite
import org.apache.pekko.stream.Materializer
import org.apache.pekko.stream.scaladsl.Source
import org.apache.pekko.util.ByteString
import play.api.{Application, Configuration}
import play.api.http.HttpErrorHandler
import play.api.inject.bind
import play.api.inject.guice.GuiceApplicationBuilder
import play.api.libs.Files.{TemporaryFile, TemporaryFileCreator}
import play.api.libs.json.Json
import play.api.mvc.{PlayBodyParsers, RawBuffer, RequestHeader, Result, Results}
import play.api.test.{FakeHeaders, FakeRequest, Helpers}
import play.api.test.Helpers.defaultAwaitTimeout
import scala.concurrent.{Await, ExecutionContext, Future}
import scala.concurrent.duration.*
import scala.util.Try

final class PaymosPlayModuleAndActionSuite extends FunSuite:

  private val PrimarySecret = "whsec_play_primary_secret_001"
  private val PreviousSecret = "whsec_play_previous_secret_000"
  private val FixedNow = 1700000000L

  private def withPlayApp[A](extraConf: Map[String, Any] = Map.empty)(block: Application => A): A =
    val app = new GuiceApplicationBuilder()
      .configure(extraConf)
      .build()
    try block(app)
    finally Helpers.running(app)(())

  private def eventBytes(eventId: String, eventType: String = "invoice.paid"): Array[Byte] =
    s"""{"event_id":"$eventId","event_type":"$eventType","version":1,"occurred_at":$FixedNow,"data":{"invoice_id":"inv_orders_live_1","status":"paid","is_test":true}}"""
      .getBytes("UTF-8")

  private def assertProblemResult(
      resultFuture: Future[play.api.mvc.Result],
      expectedStatus: Int,
      expectedCode: String
  )(using mat: Materializer): Map[String, Any] =
    val result = Await.result(resultFuture, 10.seconds)
    assertEquals(result.header.status, expectedStatus)
    assertEquals(result.body.contentType, Some(PaymosProblemDetails.ProblemJsonMediaType))
    assertEquals(result.header.headers.get("X-Content-Type-Options"), Some("nosniff"))
    assertEquals(result.header.headers.get("Cache-Control"), Some("no-store"))
    val bodyStr = Await.result(result.body.consumeData, 10.seconds).utf8String
    val parsed = PaymosJson.parseObject(bodyStr)
    assertEquals(PaymosJson.getLong(parsed, "status"), Some(expectedStatus.toLong))
    assertEquals(PaymosJson.getString(parsed, "code"), Some(expectedCode))
    assertEquals(
      PaymosJson.getString(parsed, "type"),
      Some(s"https://paymos.io/docs/errors/codes#$expectedCode")
    )
    parsed

  test("PaymosConfig loads via PaymosModule, fails closed on bad config, and redacts secrets in toString"):
    val testApiSecret = "sk_test_config_secret_99"
    withPlayApp(
      Map(
        "paymos.api-key" -> "pk_test_config_key_1",
        "paymos.api-secret" -> testApiSecret,
        "paymos.webhook.secret" -> PrimarySecret,
        "paymos.webhook.previous-secret" -> PreviousSecret,
        "paymos.webhook.tolerance-seconds" -> 0
      )
    ) { app =>
      val cfg = app.injector.instanceOf[PaymosConfig]
      val store = app.injector.instanceOf[PaymosReplayStore]
      val action = app.injector.instanceOf[PaymosWebhookAction]

      assertEquals(cfg.normalizedApiBaseUrl, "https://api.paymos.io")
      assertEquals(cfg.webhookToleranceSeconds, 0L)
      assert(store.isInstanceOf[InMemoryPaymosReplayStore])
      assert(action != null)

      val rendered = cfg.toString
      assert(!rendered.contains(testApiSecret), s"toString leaked apiSecret: $rendered")
      assert(!rendered.contains(PrimarySecret), s"toString leaked webhookSecret: $rendered")
      assert(!rendered.contains(PreviousSecret), s"toString leaked previousWebhookSecret: $rendered")
      assert(rendered.contains("pk_test_****"))
      assert(rendered.contains(PaymosRedactor.Redacted))

      // Compile-time DI PaymosComponents wires identically
      val components = new PaymosComponents:
        override def configuration: Configuration = app.configuration
        override def playBodyParsers: PlayBodyParsers = app.injector.instanceOf[PlayBodyParsers]
        override implicit def executionContext: ExecutionContext = app.injector.instanceOf[ExecutionContext]
        override implicit def materializer: Materializer = app.materializer
      assertEquals(components.paymosConfig.normalizedApiBaseUrl, "https://api.paymos.io")
      assert(components.paymosWebhookAction != null)
    }

    // Fail-closed config rejections
    val badConfigs: Seq[Map[String, Any]] = Seq(
      Map("paymos.api-base-url" -> "https://evil.example.com"),
      Map("paymos.api-base-url" -> "http://127.0.0.1:8080", "paymos.allow-insecure-loopback" -> false),
      Map("paymos.api-key" -> "pk_test_only_1"),
      Map("paymos.api-key" -> "wgt_public_1", "paymos.api-secret" -> "sk_test_1"),
      Map("paymos.api-key" -> "pk_live_1", "paymos.api-secret" -> "sk_test_1"),
      Map(
        "paymos.api-key" -> "pk_live_1",
        "paymos.api-secret" -> "sk_live_1",
        "paymos.webhook.secret" -> "whsec_test_mismatch_1"
      ),
      Map(
        "paymos.api-key" -> "pk_test_1",
        "paymos.api-secret" -> "sk_test_1",
        "paymos.webhook.secret" -> "whsec_live_mismatch_1"
      ),
      Map(
        "paymos.api-key" -> "rk_live_1",
        "paymos.api-secret" -> "sk_live_1",
        "paymos.webhook.secret" -> "whsec_test_mismatch_2"
      ),
      Map(
        "paymos.api-key" -> "rk_test_1",
        "paymos.api-secret" -> "sk_test_1",
        "paymos.webhook.secret" -> "whsec_live_mismatch_2"
      ),
      Map(
        "paymos.api-key" -> "pk_live_1",
        "paymos.api-secret" -> "sk_live_1",
        "paymos.webhook.secret" -> "whsec_live_ok_1",
        "paymos.webhook.previous-secret" -> "whsec_test_prev_bad_1"
      ),
      Map(
        "paymos.webhook.secret" -> "whsec_live_only_1",
        "paymos.webhook.previous-secret" -> "whsec_test_only_2"
      ),
      Map("paymos.webhook.secret" -> "not_a_whsec"),
      Map("paymos.webhook.secret" -> ""),
      Map("paymos.webhook.previous-secret" -> PreviousSecret),
      Map("paymos.webhook.tolerance-seconds" -> -1),
      Map("paymos.webhook.tolerance-seconds" -> 86401),
      Map("paymos.webhook.max-body-bytes" -> 0),
      Map("paymos.webhook.max-body-bytes" -> (1024 * 1024 + 1))
    )
    for bad <- badConfigs do
      intercept[IllegalArgumentException](
        PaymosConfig.fromConfiguration(Configuration.from(bad))
      )

  test("PaymosWebhookAction executes real Play Action: 200, rotation, 405, 415, 400 legacy/dup, 413, 401 zero-oracle"):
    withPlayApp(
      Map(
        "paymos.webhook.secret" -> PrimarySecret,
        "paymos.webhook.previous-secret" -> PreviousSecret,
        "paymos.webhook.max-body-bytes" -> 2048
      )
    ) { app =>
      given mat: Materializer = app.materializer
      val baseAction = app.injector.instanceOf[PaymosWebhookAction].withClock(() => FixedNow)

      val endpoint = baseAction.handle { (req: PaymosWebhookRequest[RawBuffer]) =>
        Results.Ok(
          Json.obj(
            "event_id" -> req.event.eventId,
            "invoice_id" -> (req.event.dataAsPlayJson \ "invoice_id").asOpt[String],
            "is_duplicate" -> req.isDuplicate,
            "raw_len" -> req.rawBodyLength
          )
        )
      }

      val body = eventBytes("evt_play_1")
      val sigPrimary = PaymosWebhookVerifier.generateHeader(PrimarySecret, body, FixedNow)
      val sigPrevious = PaymosWebhookVerifier.generateHeader(PreviousSecret, body, FixedNow)

      // 1. Valid primary signature -> 200 OK (is_duplicate = false)
      val req1 = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> sigPrimary, "Content-Type" -> "application/json")
        .withBody(ByteString(body))
      val res1 = Helpers.call(endpoint, req1)
      assertEquals(Helpers.status(res1), 200)
      val json1 = Json.parse(Helpers.contentAsString(res1))
      assertEquals((json1 \ "event_id").as[String], "evt_play_1")
      assertEquals((json1 \ "invoice_id").as[String], "inv_orders_live_1")
      assertEquals((json1 \ "is_duplicate").as[Boolean], false)
      assertEquals((json1 \ "raw_len").as[Int], body.length)

      // 2. Second delivery signed with rotated previousWebhookSecret -> 200 OK (is_duplicate = true)
      val req2 = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> sigPrevious, "Content-Encoding" -> "identity")
        .withBody(ByteString(body))
      val res2 = Helpers.call(endpoint, req2)
      assertEquals(Helpers.status(res2), 200)
      assertEquals((Json.parse(Helpers.contentAsString(res2)) \ "is_duplicate").as[Boolean], true)

      // 3. Non-POST -> 405 Method Not Allowed + Allow: POST
      for method <- Seq("GET", "PUT", "DELETE") do
        val badMethodReq = FakeRequest(method, "/webhooks/paymos").withBody(ByteString.empty)
        val badMethodRes = Helpers.call(endpoint, badMethodReq)
        assertProblemResult(badMethodRes, 405, "method_not_allowed")
        assertEquals(Helpers.headers(badMethodRes).get("Allow"), Some("POST"))

      // 4. Non-identity Content-Encoding (case-insensitive comma-list-aware) -> 415
      for enc <- Seq("gzip", "GZIP", "deflate", "br", "identity, gzip", "IDENTITY, deflate") do
        val encReq = FakeRequest("POST", "/webhooks/paymos")
          .withHeaders("X-Webhook-Signature" -> sigPrimary, "Content-Encoding" -> enc)
          .withBody(ByteString(body))
        assertProblemResult(Helpers.call(endpoint, encReq), 415, "unsupported_media_type")

      // 5. Legacy alias signature header (alone and alongside valid X-Webhook-Signature) -> 400
      val legacyHeader = "X-" + "Paymos-Signature"
      for hdrSeq <- Seq(
            Seq(legacyHeader -> sigPrimary),
            Seq("X-Webhook-Signature" -> sigPrimary, legacyHeader -> sigPrimary)
          )
      do
        val legReq = FakeRequest("POST", "/webhooks/paymos", FakeHeaders(hdrSeq), ByteString(body))
        assertProblemResult(Helpers.call(endpoint, legReq), 400, "invalid_signature_header")

      // 6. Duplicate X-Webhook-Signature headers -> 400
      val dupReq = FakeRequest(
        "POST",
        "/webhooks/paymos",
        FakeHeaders(Seq("X-Webhook-Signature" -> sigPrimary, "x-webhook-signature" -> sigPrimary)),
        ByteString(body)
      )
      assertProblemResult(Helpers.call(endpoint, dupReq), 400, "duplicate_signature_header")

      // 7. Oversized body (> max-body-bytes 2048): Content-Length fast-fail AND streaming parser cap -> 413
      val clTooBigReq = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> sigPrimary, "Content-Length" -> "9999")
        .withBody(ByteString(body))
      assertProblemResult(Helpers.call(endpoint, clTooBigReq), 413, "payload_too_large")

      val bigBody = ("{" + (" " * 3000) + "}").getBytes("UTF-8")
      val bigSig = PaymosWebhookVerifier.generateHeader(PrimarySecret, bigBody, FixedNow)
      val streamTooBigReq = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> bigSig)
        .withBody(ByteString(bigBody))
      assertProblemResult(Helpers.call(endpoint, streamTooBigReq), 413, "payload_too_large")

      // 8. Valid signature over malformed JSON / duplicate JSON key -> 400 invalid_payload
      val badJson = "{not-json".getBytes("UTF-8")
      val badJsonSig = PaymosWebhookVerifier.generateHeader(PrimarySecret, badJson, FixedNow)
      val badJsonReq = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> badJsonSig)
        .withBody(ByteString(badJson))
      assertProblemResult(Helpers.call(endpoint, badJsonReq), 400, "invalid_payload")

      // 9. ZERO secret-presence oracle: configured, None, and invalid secrets all return BYTE-IDENTICAL 401!
      val unconfiguredEndpoint = baseAction.withSecrets(None, None).handle(_ => Results.Ok("ok"))
      val invalidSecretEndpoint = baseAction.withSecrets(Some("pk_test_not_whsec"), None).handle(_ => Results.Ok("ok"))
      val wrongSig = PaymosWebhookVerifier.generateHeader("whsec_wrong_secret_999", body, FixedNow)
      val staleSig = PaymosWebhookVerifier.generateHeader(PrimarySecret, body, FixedNow - 600L)

      val observedBodies = scala.collection.mutable.Set.empty[String]
      for ep <- Seq(endpoint, unconfiguredEndpoint, invalidSecretEndpoint) do
        for hdrs <- Seq(
              Seq.empty[(String, String)],
              Seq("X-Webhook-Signature" -> "malformed"),
              Seq("X-Webhook-Signature" -> wrongSig),
              Seq("X-Webhook-Signature" -> staleSig)
            )
        do
          val req = FakeRequest("POST", "/webhooks/paymos", FakeHeaders(hdrs), ByteString(body))
          val resF = Helpers.call(ep, req)
          assertProblemResult(resF, 401, "invalid_signature")
          observedBodies += Helpers.contentAsString(resF)

      assertEquals(observedBodies.size, 1, s"Expected uniform 401 body across all oracle cases: $observedBodies")
    }

  test("PaymosWebhookAction rolls back PaymosReplayStore on 5xx Result, Future.failed, and sync throw"):
    withPlayApp(Map("paymos.webhook.secret" -> PrimarySecret)) { app =>
      given mat: Materializer = app.materializer
      val store = app.injector.instanceOf[PaymosReplayStore]
      val action = app.injector.instanceOf[PaymosWebhookAction].withClock(() => FixedNow)

      // 1. Downstream 500 rolls back replay entry so retry succeeds with isDuplicate = false
      var attempts500 = 0
      val flaky500 = action.handle { req =>
        attempts500 += 1
        if attempts500 == 1 then Results.InternalServerError("transient db error")
        else Results.Ok(Json.obj("attempt" -> attempts500, "is_duplicate" -> req.isDuplicate))
      }
      val b500 = eventBytes("evt_rollback_500")
      val s500 = PaymosWebhookVerifier.generateHeader(PrimarySecret, b500, FixedNow)
      val req500 = () =>
        FakeRequest("POST", "/webhooks/paymos")
          .withHeaders("X-Webhook-Signature" -> s500)
          .withBody(ByteString(b500))

      assertEquals(Helpers.status(Helpers.call(flaky500, req500())), 500)
      assertEquals(Await.result(store.hasSeen("evt_rollback_500"), 5.seconds), false)

      val retry500 = Helpers.call(flaky500, req500())
      assertEquals(Helpers.status(retry500), 200)
      assertEquals((Json.parse(Helpers.contentAsString(retry500)) \ "is_duplicate").as[Boolean], false)
      assertEquals(Await.result(store.hasSeen("evt_rollback_500"), 5.seconds), true)

      val third500 = Helpers.call(flaky500, req500())
      assertEquals((Json.parse(Helpers.contentAsString(third500)) \ "is_duplicate").as[Boolean], true)

      // 2. Downstream Future.failed rolls back replay entry
      val failingFutureAction = action.async { _ =>
        Future.failed(new RuntimeException("downstream timeout"))
      }
      val bFail = eventBytes("evt_rollback_future")
      val sFail = PaymosWebhookVerifier.generateHeader(PrimarySecret, bFail, FixedNow)
      intercept[RuntimeException] {
        Await.result(
          Helpers.call(
            failingFutureAction,
            FakeRequest("POST", "/webhooks/paymos")
              .withHeaders("X-Webhook-Signature" -> sFail)
              .withBody(ByteString(bFail))
          ),
          10.seconds
        )
      }
      assertEquals(Await.result(store.hasSeen("evt_rollback_future"), 5.seconds), false)

      // 3. Downstream synchronous throw rolls back replay entry
      val syncThrowAction = action.handle { _ =>
        throw new IllegalStateException("sync failure")
      }
      val bSync = eventBytes("evt_rollback_sync")
      val sSync = PaymosWebhookVerifier.generateHeader(PrimarySecret, bSync, FixedNow)
      intercept[IllegalStateException] {
        Await.result(
          Helpers.call(
            syncThrowAction,
            FakeRequest("POST", "/webhooks/paymos")
              .withHeaders("X-Webhook-Signature" -> sSync)
              .withBody(ByteString(bSync))
          ),
          10.seconds
        )
      }
      assertEquals(Await.result(store.hasSeen("evt_rollback_sync"), 5.seconds), false)

      // 4. Downstream 204 No Content keeps replay entry marked
      val noContentAction = action.handle { req =>
        if req.isDuplicate then Results.Ok("dup") else Results.NoContent
      }
      val b204 = eventBytes("evt_keep_204")
      val s204 = PaymosWebhookVerifier.generateHeader(PrimarySecret, b204, FixedNow)
      val r204a = Helpers.call(
        noContentAction,
        FakeRequest("POST", "/webhooks/paymos")
          .withHeaders("X-Webhook-Signature" -> s204)
          .withBody(ByteString(b204))
      )
      assertEquals(Helpers.status(r204a), 204)
      assertEquals(Await.result(store.hasSeen("evt_keep_204"), 5.seconds), true)
    }

  test("InMemoryPaymosReplayStore preserves strict insertion order and TTL eviction"):
    var nowSec = 100.0
    val store = new InMemoryPaymosReplayStore(maxEntries = 2, ttlSeconds = 60L, clockSeconds = () => nowSec)
    assertEquals(Await.result(store.tryAcquire("evt_old"), 5.seconds), true)
    nowSec = 110.0
    assertEquals(Await.result(store.tryAcquire("evt_fresh"), 5.seconds), true)

    // Replaying evt_old MUST NOT refresh its eviction position
    assertEquals(Await.result(store.hasSeen("evt_old"), 5.seconds), true)
    assertEquals(Await.result(store.tryAcquire("evt_old"), 5.seconds), false)

    nowSec = 120.0
    assertEquals(Await.result(store.tryAcquire("evt_newest"), 5.seconds), true)
    assertEquals(Await.result(store.hasSeen("evt_old"), 5.seconds), false)
    assertEquals(Await.result(store.hasSeen("evt_fresh"), 5.seconds), true)
    assertEquals(Await.result(store.hasSeen("evt_newest"), 5.seconds), true)

    // TTL expiration
    nowSec = 185.0
    assertEquals(Await.result(store.hasSeen("evt_newest"), 5.seconds), false)
    assertEquals(store.size, 0)

  test("[L-2] replay stores fail closed on null or blank eventId"):
    val memStore = new InMemoryPaymosReplayStore()
    for badId <- Seq(null, "", "   ", "\t\n") do
      intercept[IllegalArgumentException](Await.result(memStore.tryAcquire(badId), 5.seconds))
      intercept[IllegalArgumentException](Await.result(NoopPaymosReplayStore.tryAcquire(badId), 5.seconds))

  test("[H-1][M-2][L-1] >100 KiB multi-chunk webhook stays 100% in memory (zero /tmp spill) and oversized stream returns 413 without HttpErrorHandler"):
    val tempFileCreates = new AtomicInteger(0)
    val clientErrorCalls = new AtomicInteger(0)

    val spyTempFileCreator = new TemporaryFileCreator:
      override def create(prefix: String, suffix: String): TemporaryFile =
        tempFileCreates.incrementAndGet()
        throw new AssertionError(s"Unexpected temp file creation: $prefix$suffix")
      override def create(path: Path): TemporaryFile =
        tempFileCreates.incrementAndGet()
        throw new AssertionError(s"Unexpected temp file creation from path: $path")
      override def delete(file: TemporaryFile): Try[Boolean] = Try(true)

    val spyErrorHandler = new HttpErrorHandler:
      override def onClientError(request: RequestHeader, statusCode: Int, message: String): Future[Result] =
        clientErrorCalls.incrementAndGet()
        Future.successful(Results.Status(statusCode)(s"spy-client-error:$message"))
      override def onServerError(request: RequestHeader, exception: Throwable): Future[Result] =
        Future.successful(Results.InternalServerError("spy-server-error"))

    val app = new GuiceApplicationBuilder()
      .configure(
        Map(
          "paymos.webhook.secret" -> PrimarySecret,
          "paymos.webhook.max-body-bytes" -> (1024 * 1024),
          "paymos.webhook.require-known-event-type" -> true
        )
      )
      .overrides(
        bind[TemporaryFileCreator].toInstance(spyTempFileCreator),
        bind[HttpErrorHandler].toInstance(spyErrorHandler)
      )
      .build()

    try
      given mat: Materializer = app.materializer
      val action = app.injector.instanceOf[PaymosWebhookAction].withClock(() => FixedNow)

      val endpoint = action.async { (req: PaymosWebhookRequest[RawBuffer]) =>
        val inMemoryBytesOpt = req.body.asBytes()
        Future.successful(
          Results.Ok(
            Json.obj(
              "event_id" -> req.event.eventId,
              "in_memory_present" -> inMemoryBytesOpt.isDefined,
              "in_memory_len" -> inMemoryBytesOpt.map(_.length).getOrElse(-1),
              "raw_len" -> req.rawBodyLength
            )
          )
        )
      }

      // 1. ~256 KiB (> 100 KiB Play default memoryThreshold!) streamed in 16 KiB chunks: ZERO /tmp spill & asBytes() == Some(...)
      val padding256k = "x" * (256 * 1024)
      val payload256k =
        s"""{"event_id":"evt_256k","event_type":"invoice.paid","version":1,"occurred_at":$FixedNow,"data":{"invoice_id":"inv_1","note":"$padding256k"}}"""
          .getBytes("UTF-8")
      assert(payload256k.length > 256 * 1024)
      val sig256k = PaymosWebhookVerifier.generateHeader(PrimarySecret, payload256k, FixedNow)

      val chunks256k = payload256k.grouped(16 * 1024).map(ByteString(_)).toVector
      val reqHdr256k = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> sig256k, "Content-Type" -> "application/json")
      val res256k = endpoint(reqHdr256k).run(Source(chunks256k))
      assertEquals(Helpers.status(res256k), 200)
      val json256k = Json.parse(Helpers.contentAsString(res256k))
      assertEquals((json256k \ "event_id").as[String], "evt_256k")
      assertEquals((json256k \ "in_memory_present").as[Boolean], true)
      assertEquals((json256k \ "in_memory_len").as[Int], payload256k.length)
      assertEquals((json256k \ "raw_len").as[Int], payload256k.length)
      assertEquals(tempFileCreates.get(), 0, "Expected ZERO temp file spills for 256 KiB webhook")
      assertEquals(clientErrorCalls.get(), 0)

      // 2. Exact 1 MiB (1048576 bytes) multi-chunk webhook: ZERO /tmp spill & 200 OK
      val envelopePrefix =
        s"""{"event_id":"evt_1mib","event_type":"invoice.paid","version":1,"occurred_at":$FixedNow,"data":{"pad":""""
      val envelopeSuffix = """"}}"""
      val exactPadLen = (1024 * 1024) - envelopePrefix.length - envelopeSuffix.length
      val payload1MiB = (envelopePrefix + ("a" * exactPadLen) + envelopeSuffix).getBytes("UTF-8")
      assertEquals(payload1MiB.length, 1024 * 1024)
      val sig1MiB = PaymosWebhookVerifier.generateHeader(PrimarySecret, payload1MiB, FixedNow)
      val chunks1MiB = payload1MiB.grouped(32 * 1024).map(ByteString(_)).toVector
      val reqHdr1MiB = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> sig1MiB, "Content-Type" -> "application/json")
      val res1MiB = endpoint(reqHdr1MiB).run(Source(chunks1MiB))
      assertEquals(Helpers.status(res1MiB), 200)
      assertEquals((Json.parse(Helpers.contentAsString(res1MiB)) \ "in_memory_present").as[Boolean], true)
      assertEquals(tempFileCreates.get(), 0, "Expected ZERO temp file spills for exact 1 MiB webhook")

      // 3. Oversized multi-chunk stream (NO Content-Length header, 1 MiB + 16 KiB): 413 RFC 9457, ZERO /tmp spill, ZERO HttpErrorHandler calls!
      val oversizedChunks = Vector.fill(65)(ByteString(Array.fill[Byte](16 * 1024)('z'.toByte)))
      val reqHdrOver = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> sig256k, "Content-Type" -> "application/json")
      val resOver = endpoint(reqHdrOver).run(Source(oversizedChunks))
      assertProblemResult(resOver, 413, "payload_too_large")
      assertEquals(tempFileCreates.get(), 0, "Expected ZERO temp file spills on oversized stream")
      assertEquals(clientErrorCalls.get(), 0, "HttpErrorHandler.onClientError must NEVER be invoked on oversized stream")

      // 4. [L-1] require-known-event-type = true rejects unknown event_type with 400 invalid_payload
      val unknownEvBytes = eventBytes("evt_unknown_play", eventType = "custom.unknown")
      val unknownEvSig = PaymosWebhookVerifier.generateHeader(PrimarySecret, unknownEvBytes, FixedNow)
      val unknownReq = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> unknownEvSig)
        .withBody(ByteString(unknownEvBytes))
      assertProblemResult(Helpers.call(endpoint, unknownReq), 400, "invalid_payload")
    finally Helpers.running(app)(())

  test("PaymosConfig exposes expectedWebhookIsTest and PaymosWebhookAction enforces strict JsBoolean data.is_test before replayStore"):
    val liveApiGenericWh = PaymosConfig.fromConfiguration(
      Configuration.from(
        Map(
          "paymos.api-key" -> "pk_live_env_1",
          "paymos.api-secret" -> "sk_live_env_1",
          "paymos.webhook.secret" -> PrimarySecret
        )
      )
    )
    assertEquals(liveApiGenericWh.expectedWebhookIsTest, Some(false))

    val testWebhookOnly = PaymosConfig.fromConfiguration(
      Configuration.from(Map("paymos.webhook.secret" -> "whsec_test_only_env_1"))
    )
    assertEquals(testWebhookOnly.expectedWebhookIsTest, Some(true))

    val genericWebhookOnly = PaymosConfig.fromConfiguration(
      Configuration.from(Map("paymos.webhook.secret" -> PrimarySecret))
    )
    assertEquals(genericWebhookOnly.expectedWebhookIsTest, None)

    // 1. Live apiKey + generic whsec_* enforces strict JsBoolean data.is_test == false before replayStore
    withPlayApp(
      Map(
        "paymos.api-key" -> "pk_live_action_1",
        "paymos.api-secret" -> "sk_live_action_1",
        "paymos.webhook.secret" -> PrimarySecret
      )
    ) { app =>
      given mat: Materializer = app.materializer
      val store = app.injector.instanceOf[PaymosReplayStore]
      val action = app.injector.instanceOf[PaymosWebhookAction].withClock(() => FixedNow)
      val downstreamCalls = new AtomicInteger(0)
      val endpoint = action.handle { req =>
        downstreamCalls.incrementAndGet()
        Results.Ok(req.event.eventId)
      }

      val rejectedPayloads: Seq[(String, String)] = Seq(
        ("evt_live_reject_true", """{"invoice_id":"inv_1","is_test":true}"""),
        ("evt_live_reject_missing", """{"invoice_id":"inv_1"}"""),
        ("evt_live_reject_null", """{"invoice_id":"inv_1","is_test":null}"""),
        ("evt_live_reject_string", """{"invoice_id":"inv_1","is_test":"false"}"""),
        ("evt_live_reject_number", """{"invoice_id":"inv_1","is_test":0}""")
      )
      for (eventId, dataJson) <- rejectedPayloads do
        val body =
          s"""{"event_id":"$eventId","event_type":"invoice.paid","version":1,"occurred_at":$FixedNow,"data":$dataJson}"""
            .getBytes("UTF-8")
        val sig = PaymosWebhookVerifier.generateHeader(PrimarySecret, body, FixedNow)
        val req = FakeRequest("POST", "/webhooks/paymos")
          .withHeaders("X-Webhook-Signature" -> sig)
          .withBody(ByteString(body))
        assertProblemResult(Helpers.call(endpoint, req), 403, "environment_mismatch")
        assertEquals(
          Await.result(store.hasSeen(eventId), 5.seconds),
          false,
          s"Replay store must not record rejected event $eventId"
        )
      assertEquals(downstreamCalls.get(), 0)

      // Runtime withSecrets conflicting with live apiKey fails closed with 403 before replayStore
      val conflictingOverride = action.withSecrets(Some("whsec_test_override_99"), None).handle { req =>
        downstreamCalls.incrementAndGet()
        Results.Ok(req.event.eventId)
      }
      val conflictBody =
        s"""{"event_id":"evt_live_conflict_override","event_type":"invoice.paid","version":1,"occurred_at":$FixedNow,"data":{"invoice_id":"inv_1","is_test":false}}"""
          .getBytes("UTF-8")
      val conflictSig = PaymosWebhookVerifier.generateHeader("whsec_test_override_99", conflictBody, FixedNow)
      val conflictReq = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> conflictSig)
        .withBody(ByteString(conflictBody))
      assertProblemResult(Helpers.call(conflictingOverride, conflictReq), 403, "environment_mismatch")
      assertEquals(Await.result(store.hasSeen("evt_live_conflict_override"), 5.seconds), false)
      assertEquals(downstreamCalls.get(), 0)

      // Matching strict boolean is_test: false succeeds and records in replayStore
      val liveOkBody =
        s"""{"event_id":"evt_live_ok_1","event_type":"invoice.paid","version":1,"occurred_at":$FixedNow,"data":{"invoice_id":"inv_1","is_test":false}}"""
          .getBytes("UTF-8")
      val liveOkSig = PaymosWebhookVerifier.generateHeader(PrimarySecret, liveOkBody, FixedNow)
      val liveOkReq = FakeRequest("POST", "/webhooks/paymos")
        .withHeaders("X-Webhook-Signature" -> liveOkSig)
        .withBody(ByteString(liveOkBody))
      val liveOkRes = Helpers.call(endpoint, liveOkReq)
      assertEquals(Helpers.status(liveOkRes), 200)
      assertEquals(downstreamCalls.get(), 1)
      assertEquals(Await.result(store.hasSeen("evt_live_ok_1"), 5.seconds), true)
    }

    // 2. Webhook-only explicit whsec_test_* enforces strict JsBoolean data.is_test == true before replayStore
    val testSecret = "whsec_test_action_only_001"
    withPlayApp(Map("paymos.webhook.secret" -> testSecret)) { app =>
      given mat: Materializer = app.materializer
      val store = app.injector.instanceOf[PaymosReplayStore]
      val action = app.injector.instanceOf[PaymosWebhookAction].withClock(() => FixedNow)
      val downstreamCalls = new AtomicInteger(0)
      val endpoint = action.handle { req =>
        downstreamCalls.incrementAndGet()
        Results.Ok(req.event.eventId)
      }

      val livePayloadOnTestSecret =
        s"""{"event_id":"evt_test_reject_false","event_type":"invoice.paid","version":1,"occurred_at":$FixedNow,"data":{"invoice_id":"inv_2","is_test":false}}"""
          .getBytes("UTF-8")
      val sigReject = PaymosWebhookVerifier.generateHeader(testSecret, livePayloadOnTestSecret, FixedNow)
      assertProblemResult(
        Helpers.call(
          endpoint,
          FakeRequest("POST", "/webhooks/paymos")
            .withHeaders("X-Webhook-Signature" -> sigReject)
            .withBody(ByteString(livePayloadOnTestSecret))
        ),
        403,
        "environment_mismatch"
      )
      assertEquals(Await.result(store.hasSeen("evt_test_reject_false"), 5.seconds), false)
      assertEquals(downstreamCalls.get(), 0)

      val testPayloadOk = eventBytes("evt_test_ok_1")
      val sigOk = PaymosWebhookVerifier.generateHeader(testSecret, testPayloadOk, FixedNow)
      val resOk = Helpers.call(
        endpoint,
        FakeRequest("POST", "/webhooks/paymos")
          .withHeaders("X-Webhook-Signature" -> sigOk)
          .withBody(ByteString(testPayloadOk))
      )
      assertEquals(Helpers.status(resOk), 200)
      assertEquals(downstreamCalls.get(), 1)
      assertEquals(Await.result(store.hasSeen("evt_test_ok_1"), 5.seconds), true)
    }
