package io.paymos.play

import io.paymos.play.core.{
  PaymosCatalog,
  PaymosCheckoutUrlValidator,
  PaymosRedactor,
  PaymosSigner,
  PaymosWebhookVerifier
}
import play.api.Configuration

/** Immutable, fail-closed Play Framework configuration for Paymos (`paymos.*`).
  *
  * Validates every origin, credential prefix, environment pairing, tolerance window, body cap, and
  * replay cache bound on construction. `toString()` redacts all secrets and masks API keys so Play
  * startup logs and error traces never leak credentials.
  */
final case class PaymosConfig(
    apiBaseUrl: String = PaymosCatalog.ApiBaseUrl,
    allowInsecureLoopback: Boolean = false,
    apiKey: Option[String] = None,
    apiSecret: Option[String] = None,
    webhookSecret: Option[String] = None,
    previousWebhookSecret: Option[String] = None,
    webhookToleranceSeconds: Long = PaymosCatalog.DefaultWebhookToleranceSeconds,
    webhookMaxBodyBytes: Int = PaymosCatalog.MaxWebhookPayloadBytes,
    requireKnownEventType: Boolean = false,
    replayCacheEnabled: Boolean = true,
    replayCacheMaxEntries: Int = 10_000,
    replayCacheTtlSeconds: Long = 86_400L
):
  /** Normalized canonical API origin (`https://api.paymos.io` unless loopback explicitly enabled). */
  val normalizedApiBaseUrl: String =
    PaymosCheckoutUrlValidator.validateApiBaseUrl(apiBaseUrl, allowInsecureLoopback)

  /** Validated API key metadata when outbound Merchant API credentials are configured. */
  val apiKeyMetadata: Option[PaymosRedactor.KeyMetadata] = (apiKey, apiSecret) match
    case (None, None) => None
    case (Some(k), Some(s)) =>
      Some(PaymosRedactor.validateCredentialPair(k, s))
    case _ =>
      throw new IllegalArgumentException(
        "Both paymos.api-key and paymos.api-secret must be configured together."
      )

  webhookSecret.foreach(PaymosRedactor.validateWebhookSecret)

  previousWebhookSecret.foreach { prev =>
    PaymosRedactor.validateWebhookSecret(prev)
    if webhookSecret.isEmpty then
      throw new IllegalArgumentException(
        "paymos.webhook.previous-secret requires paymos.webhook.secret to be configured."
      )
  }

  /** Expected webhook `data.is_test` environment inferred strictly from `paymos.api-key`, or `None`
    * when outbound API credentials are not configured.
    */
  val apiKeyExpectedIsTest: Option[Boolean] =
    apiKeyMetadata.map(_.environment == PaymosRedactor.KeyEnvironment.Sandbox)

  private val primaryWebhookIsTest: Option[Boolean] =
    webhookSecret.flatMap(PaymosWebhookVerifier.inferWebhookSecretIsTest)

  private val previousWebhookIsTest: Option[Boolean] =
    previousWebhookSecret.flatMap(PaymosWebhookVerifier.inferWebhookSecretIsTest)

  if apiKeyExpectedIsTest.isDefined && primaryWebhookIsTest.isDefined &&
    apiKeyExpectedIsTest != primaryWebhookIsTest
  then
    throw new IllegalArgumentException(
      "paymos.webhook.secret environment prefix (whsec_live_/whsec_test_) must match paymos.api-key environment."
    )

  if apiKeyExpectedIsTest.isDefined && previousWebhookIsTest.isDefined &&
    apiKeyExpectedIsTest != previousWebhookIsTest
  then
    throw new IllegalArgumentException(
      "paymos.webhook.previous-secret environment prefix (whsec_live_/whsec_test_) must match paymos.api-key environment."
    )

  if primaryWebhookIsTest.isDefined && previousWebhookIsTest.isDefined &&
    primaryWebhookIsTest != previousWebhookIsTest
  then
    throw new IllegalArgumentException(
      "paymos.webhook.previous-secret environment prefix (whsec_live_/whsec_test_) must match paymos.webhook.secret environment."
    )

  /** Expected webhook `data.is_test` environment inferred from configured `paymos.api-key` and/or
    * explicit `whsec_live_`/`whsec_test_` webhook signing secret prefixes, or `None` when
    * webhook-only with generic unprefixed `whsec_*` secret(s).
    */
  val expectedWebhookIsTest: Option[Boolean] =
    apiKeyExpectedIsTest.orElse(primaryWebhookIsTest).orElse(previousWebhookIsTest)

  require(
    webhookToleranceSeconds >= PaymosCatalog.MinWebhookToleranceSeconds &&
      webhookToleranceSeconds <= PaymosCatalog.MaxWebhookToleranceSeconds,
    s"paymos.webhook.tolerance-seconds must be between ${PaymosCatalog.MinWebhookToleranceSeconds} " +
      s"and ${PaymosCatalog.MaxWebhookToleranceSeconds}."
  )

  require(
    webhookMaxBodyBytes >= 1 && webhookMaxBodyBytes <= PaymosCatalog.MaxWebhookPayloadBytes,
    s"paymos.webhook.max-body-bytes must be between 1 and ${PaymosCatalog.MaxWebhookPayloadBytes} bytes."
  )

  require(replayCacheMaxEntries >= 1, "paymos.webhook.replay-cache.max-entries must be >= 1.")
  require(replayCacheTtlSeconds >= 1L, "paymos.webhook.replay-cache.ttl-seconds must be >= 1.")

  /** Signs a Paymos Merchant API v1 request using the configured `(apiKey, apiSecret)` pair. */
  def signRequest(
      method: String,
      path: String,
      queryParams: Seq[(String, String)] = Seq.empty,
      body: Array[Byte] = Array.emptyByteArray,
      timestampSeconds: Long = java.time.Instant.now().getEpochSecond
  ): PaymosSigner.SignedRequest =
    (apiKey, apiSecret) match
      case (Some(k), Some(s)) =>
        PaymosSigner.signRequest(k, s, method, path, queryParams, body, timestampSeconds)
      case _ =>
        throw new IllegalStateException(
          "Paymos API credentials (paymos.api-key and paymos.api-secret) are not configured."
        )

  override def toString: String =
    val maskedKey = apiKey.map(PaymosRedactor.maskKey).getOrElse("(not configured)")
    val secretState = if apiSecret.isDefined then PaymosRedactor.Redacted else "(not configured)"
    val whState = if webhookSecret.isDefined then PaymosRedactor.Redacted else "(not configured)"
    val prevWhState =
      if previousWebhookSecret.isDefined then PaymosRedactor.Redacted else "(not configured)"
    s"PaymosConfig(" +
      s"apiBaseUrl=$normalizedApiBaseUrl, " +
      s"allowInsecureLoopback=$allowInsecureLoopback, " +
      s"apiKey=$maskedKey, " +
      s"apiSecret=$secretState, " +
      s"webhookSecret=$whState, " +
      s"previousWebhookSecret=$prevWhState, " +
      s"webhookToleranceSeconds=$webhookToleranceSeconds, " +
      s"webhookMaxBodyBytes=$webhookMaxBodyBytes, " +
      s"requireKnownEventType=$requireKnownEventType, " +
      s"replayCacheEnabled=$replayCacheEnabled, " +
      s"replayCacheMaxEntries=$replayCacheMaxEntries, " +
      s"replayCacheTtlSeconds=$replayCacheTtlSeconds)"

object PaymosConfig:

  /** Loads and strictly validates `paymos.*` settings from Play `Configuration`. */
  def fromConfiguration(configuration: Configuration): PaymosConfig =
    val apiBaseUrl =
      configuration.getOptional[String]("paymos.api-base-url").getOrElse(PaymosCatalog.ApiBaseUrl)
    val allowInsecureLoopback =
      configuration.getOptional[Boolean]("paymos.allow-insecure-loopback").getOrElse(false)
    val apiKey = configuration.getOptional[String]("paymos.api-key")
    val apiSecret = configuration.getOptional[String]("paymos.api-secret")
    val webhookSecret = configuration.getOptional[String]("paymos.webhook.secret")
    val previousWebhookSecret = configuration.getOptional[String]("paymos.webhook.previous-secret")
    val toleranceSeconds = configuration
      .getOptional[Long]("paymos.webhook.tolerance-seconds")
      .getOrElse(PaymosCatalog.DefaultWebhookToleranceSeconds)
    val maxBodyBytes = configuration
      .getOptional[Int]("paymos.webhook.max-body-bytes")
      .getOrElse(PaymosCatalog.MaxWebhookPayloadBytes)
    val requireKnownEventType =
      configuration.getOptional[Boolean]("paymos.webhook.require-known-event-type").getOrElse(false)
    val replayEnabled =
      configuration.getOptional[Boolean]("paymos.webhook.replay-cache.enabled").getOrElse(true)
    val replayMaxEntries =
      configuration.getOptional[Int]("paymos.webhook.replay-cache.max-entries").getOrElse(10_000)
    val replayTtlSeconds =
      configuration.getOptional[Long]("paymos.webhook.replay-cache.ttl-seconds").getOrElse(86_400L)

    PaymosConfig(
      apiBaseUrl = apiBaseUrl,
      allowInsecureLoopback = allowInsecureLoopback,
      apiKey = apiKey,
      apiSecret = apiSecret,
      webhookSecret = webhookSecret,
      previousWebhookSecret = previousWebhookSecret,
      webhookToleranceSeconds = toleranceSeconds,
      webhookMaxBodyBytes = maxBodyBytes,
      requireKnownEventType = requireKnownEventType,
      replayCacheEnabled = replayEnabled,
      replayCacheMaxEntries = replayMaxEntries,
      replayCacheTtlSeconds = replayTtlSeconds
    )
