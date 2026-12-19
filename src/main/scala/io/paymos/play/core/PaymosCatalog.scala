package io.paymos.play.core

import java.util.Locale
import java.util.regex.Pattern

/** Immutable Paymos Merchant API v1 constants, invoice lifecycle statuses, asset and network
  * catalogs, 45 ISO 4217 fiat currency minor units, and 18 canonical webhook event types.
  *
  * Paymos is a custodial crypto payment processor with unified double-entry merchant balances per
  * asset. It accepts 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places) and
  * gold-backed `XAUT` (6 invoice decimal places, strictly separate from stablecoins) across 13
  * mainnet deposit networks (11 withdrawal and Payment Channel networks; `NEAR` and `SUI` are
  * deposit-only), invoicing in 45 ISO 4217 fiat currencies or supported crypto assets, with a 1.0%
  * standard incoming processing fee (down to 0.3% on request for high-volume merchants) and 0%
  * Paymos withdrawal commission (disclosed network fee only).
  */
object PaymosCatalog:

  /** Single shared Merchant API origin for both Production and Sandbox (selected by API key prefix). */
  val ApiBaseUrl: String = "https://api.paymos.io"

  /** Canonical Merchant API hostname. */
  val ApiHost: String = "api.paymos.io"

  /** Paymos Merchant Dashboard URL. */
  val DashboardUrl: String = "https://app.paymos.io"

  /** Canonical hosted checkout hostname (`checkout.paymos.io`). */
  val CheckoutHost: String = "checkout.paymos.io"

  /** Canonical short hosted checkout hostname (`pay.paymos.io`). */
  val ShortCheckoutHost: String = "pay.paymos.io"

  /** Canonical hosted checkout URL prefix (`https://checkout.paymos.io/invoice/{invoice_id}`). */
  val CheckoutBaseUrl: String = "https://checkout.paymos.io/invoice/"

  /** Canonical short checkout URL prefix (`https://pay.paymos.io/i/{invoice_id}`). */
  val ShortCheckoutBaseUrl: String = "https://pay.paymos.io/i/"

  /** Verified live Paymos documentation and product URLs. */
  val HomepageUrl: String = "https://paymos.io"
  val OverviewDocsUrl: String = "https://paymos.io/docs/overview"
  val WebhookVerifyDocsUrl: String = "https://paymos.io/docs/webhooks/verify"
  val ErrorCodesDocsUrl: String = "https://paymos.io/docs/errors/codes"
  val TestingDocsUrl: String = "https://paymos.io/docs/testing"
  val SupportedCurrenciesDocsUrl: String = "https://paymos.io/docs/supported-currencies"
  val PricingUrl: String = "https://paymos.io/pricing"
  val PrivacyUrl: String = "https://paymos.io/privacy"

  /** Canonical HTTP header names and Authorization scheme prefix. */
  val AuthorizationHeader: String = "Authorization"
  val AuthorizationScheme: String = "HMAC-SHA256"
  val AuthorizationSchemePrefix: String = "HMAC-SHA256 "
  val RequestTimestampHeader: String = "X-Request-Timestamp"
  val WebhookSignatureHeader: String = "X-Webhook-Signature"

  /** Module version and canonical User-Agent string. */
  val LibraryVersion: String = "1.0.0"
  val UserAgent: String = s"paymos-play/$LibraryVersion"

  /** Maximum positive Unix timestamp in seconds accepted by request signing and webhooks (12 digits). */
  val MaxUnixTimestamp: Long = 999_999_999_999L

  /** Default webhook replay protection tolerance window in seconds (5 minutes). */
  val DefaultWebhookToleranceSeconds: Long = 300L

  /** Minimum allowed webhook replay tolerance window in seconds (explicitly allowing 0). */
  val MinWebhookToleranceSeconds: Long = 0L

  /** Maximum allowed webhook replay tolerance window in seconds (24 hours). */
  val MaxWebhookToleranceSeconds: Long = 86_400L

  /** Maximum accepted raw webhook payload size in bytes (1 MiB). */
  val MaxWebhookPayloadBytes: Int = 1024 * 1024

  /** Maximum accepted `X-Webhook-Signature` header size in UTF-8 bytes. */
  val MaxWebhookHeaderBytes: Int = 4096

  /** Maximum RFC 9457 error body size in bytes (1 MiB). */
  val MaxProblemBodyBytes: Int = 1024 * 1024

  /** Canonical decimal fee constants. */
  val StandardIncomingFeePercent: String = "1.0"
  val HighVolumeIncomingFeePercent: String = "0.3"
  val PaymosWithdrawalCommissionPercent: String = "0"

  private val StrictDecimalPattern: Pattern =
    Pattern.compile("\\A(?:0|[1-9]\\d{0,19})(?:\\.\\d{1,18})?\\z")

  /** Exact 9 canonical Paymos invoice lifecycle statuses. */
  enum InvoiceStatus(
      val wireValue: String,
      val isTerminal: Boolean,
      val isPaid: Boolean,
      val category: String
  ):
    case AwaitingClient extends InvoiceStatus("awaiting_client", false, false, "open")
    case AwaitingPayment extends InvoiceStatus("awaiting_payment", false, false, "open")
    case Confirming extends InvoiceStatus("confirming", false, false, "open")
    case UnderpaidWaiting extends InvoiceStatus("underpaid_waiting", false, false, "open")
    case Paid extends InvoiceStatus("paid", true, true, "settled")
    case PaidOver extends InvoiceStatus("paid_over", true, true, "settled")
    case Underpaid extends InvoiceStatus("underpaid", true, false, "failed")
    case Expired extends InvoiceStatus("expired", true, false, "failed")
    case Cancelled extends InvoiceStatus("cancelled", true, false, "failed")

  object InvoiceStatus:
    private val byWire: Map[String, InvoiceStatus] =
      values.iterator.map(s => s.wireValue -> s).toMap

    def fromWireValue(value: String): Option[InvoiceStatus] =
      if value == null || PaymosRedactor.containsControlChar(value) || value.trim.isEmpty then None
      else byWire.get(value.trim.toLowerCase(Locale.ROOT))

  /** Supported Paymos settlement crypto asset metadata. */
  final case class SupportedAsset(
      symbol: String,
      category: String,
      invoiceDecimals: Int,
      description: String
  )

  /** Supported Paymos mainnet blockchain network metadata. */
  final case class SupportedNetwork(
      code: String,
      displayName: String,
      depositsEnabled: Boolean,
      withdrawalsEnabled: Boolean,
      paymentChannelsEnabled: Boolean
  )

  /** The 4 supported stablecoins (2 invoice decimal places). */
  val Stablecoins: Vector[String] = Vector("USDT", "USDC", "USD1", "DAI")

  /** The 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins). */
  val GoldBackedAssets: Vector[String] = Vector("XAUT")

  /** All 5 supported settlement assets: 4 stablecoins and 1 gold-backed asset (`XAUT`). */
  val SupportedAssets: Vector[SupportedAsset] = Vector(
    SupportedAsset("USDT", "Stablecoin", 2, "Tether USD stablecoin"),
    SupportedAsset("USDC", "Stablecoin", 2, "USD Coin stablecoin"),
    SupportedAsset("USD1", "Stablecoin", 2, "USD1 stablecoin"),
    SupportedAsset("DAI", "Stablecoin", 2, "DAI stablecoin"),
    SupportedAsset("XAUT", "Gold-backed asset", 6, "Tether Gold (gold-backed asset)")
  )

  /** Invoice decimal precision for each of the 5 supported crypto assets. */
  val CryptoAssetDecimals: Map[String, Int] = Map(
    "USDT" -> 2,
    "USDC" -> 2,
    "USD1" -> 2,
    "DAI" -> 2,
    "XAUT" -> 6
  )

  /** All 13 supported mainnet deposit networks (11 withdrawal & Payment Channel networks; `NEAR` and `SUI` are deposit-only). */
  val SupportedNetworks: Vector[SupportedNetwork] = Vector(
    SupportedNetwork("TRC20", "Tron", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("ERC20", "Ethereum", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("BEP20", "BNB Smart Chain", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("POLYGON", "Polygon", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("ARBITRUM", "Arbitrum", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("OPTIMISM", "Optimism", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("BASE", "Base", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("TON", "TON", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("AVAX", "Avalanche", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("SOL", "Solana", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true),
    SupportedNetwork("NEAR", "NEAR", depositsEnabled = true, withdrawalsEnabled = false, paymentChannelsEnabled = false),
    SupportedNetwork("SUI", "Sui", depositsEnabled = true, withdrawalsEnabled = false, paymentChannelsEnabled = false),
    SupportedNetwork("PLASMA", "Plasma", depositsEnabled = true, withdrawalsEnabled = true, paymentChannelsEnabled = true)
  )

  /** Canonical wire codes of all 13 mainnet deposit networks. */
  val DepositNetworks: Vector[String] = SupportedNetworks.map(_.code)

  /** Canonical wire codes of all 11 mainnet withdrawal networks. */
  val WithdrawalNetworks: Vector[String] = SupportedNetworks.filter(_.withdrawalsEnabled).map(_.code)

  /** Canonical wire codes of all 11 mainnet Payment Channel networks. */
  val PaymentChannelNetworks: Vector[String] =
    SupportedNetworks.filter(_.paymentChannelsEnabled).map(_.code)

  /** Deposit-only networks that do not support withdrawals or Payment Channels (`NEAR` and `SUI`). */
  val DepositOnlyNetworks: Vector[String] =
    SupportedNetworks.filterNot(_.withdrawalsEnabled).map(_.code)

  /** All 45 supported ISO 4217 fiat invoicing currencies mapped to minor-unit decimal precision.
    *   - 4 zero-decimal currencies: `JPY`, `KRW`, `VND`, `CLP`
    *   - 2 three-decimal currencies: `BHD`, `KWD`
    *   - 39 two-decimal currencies
    */
  val FiatCurrencies: Map[String, Int] = Map(
    // 0 decimals (4)
    "JPY" -> 0,
    "KRW" -> 0,
    "VND" -> 0,
    "CLP" -> 0,
    // 3 decimals (2)
    "BHD" -> 3,
    "KWD" -> 3,
    // 2 decimals (39)
    "USD" -> 2,
    "EUR" -> 2,
    "GBP" -> 2,
    "CHF" -> 2,
    "CAD" -> 2,
    "AUD" -> 2,
    "NZD" -> 2,
    "PLN" -> 2,
    "CZK" -> 2,
    "DKK" -> 2,
    "SEK" -> 2,
    "NOK" -> 2,
    "HUF" -> 2,
    "RUB" -> 2,
    "UAH" -> 2,
    "GEL" -> 2,
    "CNY" -> 2,
    "HKD" -> 2,
    "INR" -> 2,
    "IDR" -> 2,
    "MYR" -> 2,
    "PHP" -> 2,
    "THB" -> 2,
    "PKR" -> 2,
    "SGD" -> 2,
    "BRL" -> 2,
    "MXN" -> 2,
    "ARS" -> 2,
    "TRY" -> 2,
    "AED" -> 2,
    "ILS" -> 2,
    "NGN" -> 2,
    "ZAR" -> 2,
    "BDT" -> 2,
    "BMD" -> 2,
    "LKR" -> 2,
    "MMK" -> 2,
    "SAR" -> 2,
    "TWD" -> 2
  )

  /** Canonical invoice webhook event types (9). */
  val InvoiceWebhookEvents: Vector[String] = Vector(
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late"
  )

  /** Canonical withdrawal webhook event types (6; refunds also deliver via `withdrawal.*` with `type="refund"`). */
  val WithdrawalWebhookEvents: Vector[String] = Vector(
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound"
  )

  /** Canonical payment channel deposit webhook event types (3). */
  val PaymentChannelWebhookEvents: Vector[String] = Vector(
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.reorged",
    "payment_channel.deposit.confirmed"
  )

  /** All 18 canonical Paymos webhook event types. */
  val WebhookEvents: Vector[String] =
    InvoiceWebhookEvents ++ WithdrawalWebhookEvents ++ PaymentChannelWebhookEvents

  /** Canonical HTTP status to contract error category mapping from `contract.json`. */
  val HttpErrorCategories: Map[Int, String] = Map(
    400 -> "validation",
    401 -> "authentication",
    403 -> "permission",
    404 -> "not_found",
    409 -> "conflict",
    410 -> "gone",
    429 -> "rate_limit",
    500 -> "server",
    503 -> "unavailable"
  )

  private val StablecoinSet: Set[String] = Stablecoins.toSet
  private val GoldBackedSet: Set[String] = GoldBackedAssets.toSet
  private val DepositNetworkSet: Set[String] = DepositNetworks.toSet
  private val WithdrawalNetworkSet: Set[String] = WithdrawalNetworks.toSet
  private val DepositOnlyNetworkSet: Set[String] = DepositOnlyNetworks.toSet
  private val WebhookEventSet: Set[String] = WebhookEvents.toSet

  def isStablecoin(symbol: String): Boolean =
    symbol != null && !PaymosRedactor.containsControlChar(symbol) &&
      StablecoinSet.contains(symbol.trim.toUpperCase(Locale.ROOT))

  def isGoldBackedAsset(symbol: String): Boolean =
    symbol != null && !PaymosRedactor.containsControlChar(symbol) &&
      GoldBackedSet.contains(symbol.trim.toUpperCase(Locale.ROOT))

  def isCryptoAsset(symbol: String): Boolean =
    symbol != null && !PaymosRedactor.containsControlChar(symbol) &&
      CryptoAssetDecimals.contains(symbol.trim.toUpperCase(Locale.ROOT))

  def isFiatCurrency(code: String): Boolean =
    code != null && !PaymosRedactor.containsControlChar(code) &&
      FiatCurrencies.contains(code.trim.toUpperCase(Locale.ROOT))

  def isSupportedInvoiceCurrency(code: String): Boolean =
    isCryptoAsset(code) || isFiatCurrency(code)

  def currencyDecimals(currency: String): Int =
    if currency == null then throw new IllegalArgumentException("Currency code is required.")
    if PaymosRedactor.containsControlChar(currency) then
      throw new IllegalArgumentException("Currency code must not contain control characters.")
    if currency.trim.isEmpty then throw new IllegalArgumentException("Currency code is required.")
    val normalized = currency.trim.toUpperCase(Locale.ROOT)
    CryptoAssetDecimals
      .get(normalized)
      .orElse(FiatCurrencies.get(normalized))
      .getOrElse(throw new IllegalArgumentException("Unsupported Paymos currency."))

  def validateInvoiceAmount(rawAmount: String, currency: String): String =
    val maxDecimals = currencyDecimals(currency)
    if rawAmount == null then throw new IllegalArgumentException("Invoice amount is required.")
    if PaymosRedactor.containsControlChar(rawAmount) then
      throw new IllegalArgumentException("Invoice amount must not contain control characters.")
    if rawAmount.trim.isEmpty then throw new IllegalArgumentException("Invoice amount is required.")
    val trimmed = rawAmount.trim
    if !StrictDecimalPattern.matcher(trimmed).matches() then
      throw new IllegalArgumentException(
        "Amount must be a canonical positive decimal number without leading zeros (for example 10.00)."
      )
    val dot = trimmed.indexOf('.')
    val decimals = if dot < 0 then 0 else trimmed.length - dot - 1
    if decimals > maxDecimals then
      throw new IllegalArgumentException(
        s"Currency ${currency.trim.toUpperCase(Locale.ROOT)} supports at most $maxDecimals decimal places."
      )
    val parsed = BigDecimal(trimmed)
    if parsed <= BigDecimal(0) then
      throw new IllegalArgumentException("Invoice amount must be greater than zero.")
    trimmed

  def isDepositNetwork(network: String): Boolean =
    network != null && !PaymosRedactor.containsControlChar(network) &&
      DepositNetworkSet.contains(network.trim.toUpperCase(Locale.ROOT))

  def isWithdrawalNetwork(network: String): Boolean =
    network != null && !PaymosRedactor.containsControlChar(network) &&
      WithdrawalNetworkSet.contains(network.trim.toUpperCase(Locale.ROOT))

  def isPaymentChannelNetwork(network: String): Boolean =
    isWithdrawalNetwork(network)

  def isDepositOnlyNetwork(network: String): Boolean =
    network != null && !PaymosRedactor.containsControlChar(network) &&
      DepositOnlyNetworkSet.contains(network.trim.toUpperCase(Locale.ROOT))

  def isWebhookEventType(eventType: String): Boolean =
    eventType != null && !PaymosRedactor.containsControlChar(eventType) &&
      WebhookEventSet.contains(eventType.trim)

  def httpErrorCategory(httpStatus: Int): Option[String] =
    HttpErrorCategories.get(httpStatus)
