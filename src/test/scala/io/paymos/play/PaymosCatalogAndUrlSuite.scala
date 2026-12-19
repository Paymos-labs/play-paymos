package io.paymos.play

import io.paymos.play.core.{PaymosCatalog, PaymosCheckoutUrlValidator}
import munit.FunSuite

final class PaymosCatalogAndUrlSuite extends FunSuite:

  test("strict separation of 4 stablecoins (2dp) and gold-backed XAUT (6dp)"):
    assertEquals(PaymosCatalog.Stablecoins, Vector("USDT", "USDC", "USD1", "DAI"))
    assertEquals(PaymosCatalog.GoldBackedAssets, Vector("XAUT"))
    for sc <- PaymosCatalog.Stablecoins do
      assert(PaymosCatalog.isStablecoin(sc))
      assert(!PaymosCatalog.isGoldBackedAsset(sc))
      assert(PaymosCatalog.isCryptoAsset(sc))
      assertEquals(PaymosCatalog.currencyDecimals(sc), 2)
    val goldAsset = "XAUT"
    assert(!PaymosCatalog.isStablecoin(goldAsset))
    assert(PaymosCatalog.isGoldBackedAsset(goldAsset))
    assert(PaymosCatalog.isCryptoAsset(goldAsset))
    assertEquals(PaymosCatalog.currencyDecimals(goldAsset), 6)

  test("exact 13 deposit networks and 11 withdrawal/payment-channel networks (NEAR and SUI deposit-only)"):
    assertEquals(PaymosCatalog.DepositNetworks.length, 13)
    assertEquals(PaymosCatalog.WithdrawalNetworks.length, 11)
    assertEquals(PaymosCatalog.PaymentChannelNetworks, PaymosCatalog.WithdrawalNetworks)
    assertEquals(PaymosCatalog.DepositOnlyNetworks, Vector("NEAR", "SUI"))

    for net <- Vector("NEAR", "SUI") do
      assert(PaymosCatalog.isDepositNetwork(net))
      assert(PaymosCatalog.isDepositOnlyNetwork(net))
      assert(!PaymosCatalog.isWithdrawalNetwork(net))
      assert(!PaymosCatalog.isPaymentChannelNetwork(net))

    for net <- Vector("TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON", "AVAX", "SOL", "PLASMA") do
      assert(PaymosCatalog.isDepositNetwork(net))
      assert(PaymosCatalog.isWithdrawalNetwork(net))
      assert(PaymosCatalog.isPaymentChannelNetwork(net))
      assert(!PaymosCatalog.isDepositOnlyNetwork(net))

  test("exact 45 ISO 4217 fiat currencies (4 zero-dp, 2 three-dp, 39 two-dp) and invoice amount validation"):
    assertEquals(PaymosCatalog.FiatCurrencies.size, 45)
    assertEquals(PaymosCatalog.FiatCurrencies.count(_._2 == 0), 4)
    assertEquals(PaymosCatalog.FiatCurrencies.count(_._2 == 3), 2)
    assertEquals(PaymosCatalog.FiatCurrencies.count(_._2 == 2), 39)

    for zero <- Seq("JPY", "KRW", "VND", "CLP") do
      assertEquals(PaymosCatalog.currencyDecimals(zero), 0)
      assertEquals(PaymosCatalog.validateInvoiceAmount("1000", zero), "1000")
      intercept[IllegalArgumentException](PaymosCatalog.validateInvoiceAmount("1000.5", zero))

    for three <- Seq("BHD", "KWD") do
      assertEquals(PaymosCatalog.currencyDecimals(three), 3)
      assertEquals(PaymosCatalog.validateInvoiceAmount("12.345", three), "12.345")
      intercept[IllegalArgumentException](PaymosCatalog.validateInvoiceAmount("12.3456", three))

    assertEquals(PaymosCatalog.validateInvoiceAmount("0.123456", "XAUT"), "0.123456")
    intercept[IllegalArgumentException](PaymosCatalog.validateInvoiceAmount("0.1234567", "XAUT"))
    intercept[IllegalArgumentException](PaymosCatalog.validateInvoiceAmount("010.00", "USD"))
    intercept[IllegalArgumentException](PaymosCatalog.validateInvoiceAmount("0.00", "USD"))
    intercept[IllegalArgumentException](PaymosCatalog.validateInvoiceAmount("10.00\n", "USD"))

  test("exact 9 InvoiceStatus wire values, 18 webhook event types, and fee constants"):
    assertEquals(PaymosCatalog.InvoiceStatus.values.length, 9)
    assertEquals(
      PaymosCatalog.InvoiceStatus.values.map(_.wireValue).toVector,
      Vector(
        "awaiting_client",
        "awaiting_payment",
        "confirming",
        "underpaid_waiting",
        "paid",
        "paid_over",
        "underpaid",
        "expired",
        "cancelled"
      )
    )
    assertEquals(PaymosCatalog.WebhookEvents.length, 18)
    assertEquals(PaymosCatalog.InvoiceWebhookEvents.length, 9)
    assertEquals(PaymosCatalog.WithdrawalWebhookEvents.length, 6)
    assertEquals(PaymosCatalog.PaymentChannelWebhookEvents.length, 3)
    assert(PaymosCatalog.isWebhookEventType("invoice.paid"))
    assert(PaymosCatalog.isWebhookEventType("withdrawal.completion_rewound"))
    assert(PaymosCatalog.isWebhookEventType("payment_channel.deposit.confirmed"))
    assert(!PaymosCatalog.isWebhookEventType("invoice.unknown"))
    assertEquals(PaymosCatalog.StandardIncomingFeePercent, "1.0")
    assertEquals(PaymosCatalog.HighVolumeIncomingFeePercent, "0.3")
    assertEquals(PaymosCatalog.PaymosWithdrawalCommissionPercent, "0")

  test("API origin lock strictly pins https://api.paymos.io with explicit loopback opt-in"):
    assertEquals(PaymosCheckoutUrlValidator.validateApiOrigin("https://api.paymos.io"), "https://api.paymos.io")
    assertEquals(PaymosCheckoutUrlValidator.validateApiOrigin("https://api.paymos.io/"), "https://api.paymos.io")
    assert(PaymosCheckoutUrlValidator.isPaymosApiOrigin("https://api.paymos.io"))

    for rejected <- Seq(
          "http://api.paymos.io",
          "https://api.paymos.io:443",
          "https://api.paymos.io/v1",
          "https://evil.example.com",
          "https://api.paymos.io@evil.example.com",
          "http://127.0.0.1:8080",
          "http://localhost:9000",
          "http://[::1]:9000"
        )
    do
      intercept[IllegalArgumentException](PaymosCheckoutUrlValidator.validateApiOrigin(rejected))

    // Explicit allowInsecureLoopback = true permits ONLY loopback with explicit port
    assertEquals(
      PaymosCheckoutUrlValidator.validateApiBaseUrl("http://127.0.0.1:8080", allowInsecureLoopback = true),
      "http://127.0.0.1:8080"
    )
    assertEquals(
      PaymosCheckoutUrlValidator.validateApiBaseUrl("http://localhost:9000/", allowInsecureLoopback = true),
      "http://localhost:9000"
    )
    assertEquals(
      PaymosCheckoutUrlValidator.validateApiBaseUrl("http://[::1]:18080", allowInsecureLoopback = true),
      "http://[::1]:18080"
    )
    for badLoopback <- Seq(
          "http://localhost",
          "http://127.0.0.1",
          "http://[::1]",
          "http://127.0.0.1:0",
          "http://127.0.0.1:65536",
          "http://127.0.0.1:8080/v1",
          "http://192.168.1.10:8080",
          "http://evil.example.com:8080",
          "https://127.0.0.1:8080"
        )
    do
      intercept[IllegalArgumentException](
        PaymosCheckoutUrlValidator.validateApiBaseUrl(badLoopback, allowInsecureLoopback = true)
      )

  test("Hosted Checkout URL allowlist permits valid English IDs and rejects anchored credentials and smuggling"):
    val validEnglishIds = Seq(
      "inv_orders_live_1",
      "inv_desk_live_1",
      "inv_users_test_1",
      "inv_customers_live_99",
      "inv_task_live_1",
      "inv_work_test_1",
      "inv_transfers_live_1",
      "inv_partners_test_2"
    )
    for id <- validEnglishIds do
      assertEquals(PaymosCheckoutUrlValidator.validateInvoiceId(id), id)
      val full = s"https://checkout.paymos.io/invoice/$id"
      val short = s"https://pay.paymos.io/i/$id"
      assertEquals(PaymosCheckoutUrlValidator.buildCheckoutUrl(id), full)
      assertEquals(PaymosCheckoutUrlValidator.buildCheckoutUrl(id, short = true), short)
      assert(PaymosCheckoutUrlValidator.isValidCheckoutUrl(full))
      assert(PaymosCheckoutUrlValidator.isValidCheckoutUrl(short))

    val anchoredCredentialIds = Seq(
      "pk_live_abc",
      "pk_test_abc",
      "rk_live_abc",
      "rk_test_abc",
      "sk_" + "live_abc",
      "sk_test_abc",
      "rs_live_abc",
      "inv_sk_" + "live_x",
      "whsec_abc",
      "wgt_public_1"
    )
    for badId <- anchoredCredentialIds do
      intercept[IllegalArgumentException](PaymosCheckoutUrlValidator.validateInvoiceId(badId))
      assert(!PaymosCheckoutUrlValidator.isValidCheckoutUrl(s"https://checkout.paymos.io/invoice/$badId"))
      assert(!PaymosCheckoutUrlValidator.isValidCheckoutUrl(s"https://pay.paymos.io/i/$badId"))

    val rejectedUrls = Seq(
      "http://checkout.paymos.io/invoice/inv_1",
      "https://CHECKOUT.paymos.io/invoice/inv_1",
      "https://checkout.paymos.io:443/invoice/inv_1",
      "https://checkout.paymos.io./invoice/inv_1",
      "https://checkout.paymos.io/invoice/inv_1?x=1",
      "https://checkout.paymos.io/invoice/inv_1#frag",
      "https://checkout.paymos.io/invoice/inv%5F1",
      "https://checkout.paymos.io/invoice/inv_1/extra",
      "https://checkout.paymos.io/invoice/../i/inv_1",
      "https://pay.paymos.io/invoice/inv_1",
      "https://checkout.paymos.io/i/inv_1",
      "https://" + "paymos.io/pay/inv_1",
      "https://evil.example.com/invoice/inv_1",
      "https://user@checkout.paymos.io/invoice/inv_1",
      "https://checkout.paymos.io/invoice/" + ("a" * 129)
    )
    for badUrl <- rejectedUrls do
      assert(!PaymosCheckoutUrlValidator.isValidCheckoutUrl(badUrl), s"Expected rejection for $badUrl")
