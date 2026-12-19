package io.paymos.play

import javax.inject.{Inject, Provider, Singleton}
import play.api.{Configuration, Environment}
import play.api.inject.{Binding, Module}

/** Play Framework runtime DI module registering [[PaymosConfig]], [[PaymosReplayStore]], and
  * [[PaymosWebhookAction]]. Enabled automatically via `reference.conf`.
  */
final class PaymosModule extends Module:
  override def bindings(environment: Environment, configuration: Configuration): Seq[Binding[?]] =
    Seq(
      bind[PaymosConfig].toProvider[PaymosConfigProvider].in[Singleton],
      bind[PaymosReplayStore].toProvider[PaymosReplayStoreProvider].in[Singleton],
      bind[PaymosWebhookAction].toSelf.in[Singleton]
    )

@Singleton
final class PaymosConfigProvider @Inject() (configuration: Configuration)
    extends Provider[PaymosConfig]:
  override def get(): PaymosConfig = PaymosConfig.fromConfiguration(configuration)

@Singleton
final class PaymosReplayStoreProvider @Inject() (config: PaymosConfig)
    extends Provider[PaymosReplayStore]:
  override def get(): PaymosReplayStore =
    if config.replayCacheEnabled then
      new InMemoryPaymosReplayStore(
        maxEntries = config.replayCacheMaxEntries,
        ttlSeconds = config.replayCacheTtlSeconds
      )
    else NoopPaymosReplayStore
