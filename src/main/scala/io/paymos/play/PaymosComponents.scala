package io.paymos.play

import org.apache.pekko.stream.Materializer
import play.api.Configuration
import play.api.mvc.PlayBodyParsers
import scala.concurrent.ExecutionContext

/** Compile-time dependency injection cake trait for Play Framework 3.0 applications using
  * `BuiltInComponentsFromContext` instead of Guice runtime DI.
  */
trait PaymosComponents:
  def configuration: Configuration
  def playBodyParsers: PlayBodyParsers
  implicit def executionContext: ExecutionContext
  implicit def materializer: Materializer

  lazy val paymosConfig: PaymosConfig = PaymosConfig.fromConfiguration(configuration)

  lazy val paymosReplayStore: PaymosReplayStore =
    if paymosConfig.replayCacheEnabled then
      new InMemoryPaymosReplayStore(
        maxEntries = paymosConfig.replayCacheMaxEntries,
        ttlSeconds = paymosConfig.replayCacheTtlSeconds
      )
    else NoopPaymosReplayStore

  lazy val paymosWebhookAction: PaymosWebhookAction =
    new PaymosWebhookAction(paymosConfig, playBodyParsers, paymosReplayStore)
