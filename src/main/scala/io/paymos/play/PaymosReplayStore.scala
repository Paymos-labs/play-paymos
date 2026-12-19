package io.paymos.play

import java.util
import scala.concurrent.Future

/** Pluggable asynchronous deduplication/replay store for verified Paymos webhook `event_id`s.
  *
  * Implementations may back this trait with Redis (`SET NX EX`), PostgreSQL unique constraints,
  * or the built-in bounded [[InMemoryPaymosReplayStore]].
  */
trait PaymosReplayStore:

  /** Atomically records `eventId` if not currently seen and unexpired.
    *
    * @return `Future.successful(true)` if newly acquired (first delivery), or
    *         `Future.successful(false)` if already seen (duplicate delivery).
    */
  def tryAcquire(eventId: String): Future[Boolean]

  /** Releases a previously acquired `eventId` so Paymos webhook retries are not suppressed after a
    * downstream failure (`Future.failed` or `5xx` `Result`).
    */
  def release(eventId: String): Future[Unit]

  /** Returns `true` iff `eventId` is currently recorded and unexpired. */
  def hasSeen(eventId: String): Future[Boolean]

/** Thread-safe bounded insertion-ordered TTL replay store for verified Paymos webhook `event_id`s.
  *
  * Uses strict insertion order (`accessOrder = false`) so replaying an older `event_id` never
  * refreshes its eviction position or evicts newer unexpired events.
  */
final class InMemoryPaymosReplayStore(
    val maxEntries: Int = 10_000,
    val ttlSeconds: Long = 86_400L,
    clockSeconds: () => Double = () => System.nanoTime().toDouble / 1e9d
) extends PaymosReplayStore:

  require(maxEntries >= 1, "maxEntries must be >= 1.")
  require(ttlSeconds >= 1L, "ttlSeconds must be >= 1.")

  private val entries = new util.LinkedHashMap[String, java.lang.Double](16, 0.75f, false)

  private def evictExpiredLocked(now: Double): Unit =
    val cutoff = now - ttlSeconds.toDouble
    val it = entries.entrySet().iterator()
    var continue = true
    while it.hasNext && continue do
      val entry = it.next()
      if entry.getValue.doubleValue() <= cutoff then it.remove()
      else continue = false

  override def tryAcquire(eventId: String): Future[Boolean] =
    if eventId == null || eventId.trim.isEmpty then
      Future.failed(new IllegalArgumentException("eventId must be a non-blank string."))
    else
      val acquired = synchronized {
        val now = clockSeconds()
        evictExpiredLocked(now)
        val existing = entries.get(eventId)
        if existing != null && (now - existing.doubleValue()) < ttlSeconds.toDouble then false
        else
          if existing != null then entries.remove(eventId)
          entries.put(eventId, java.lang.Double.valueOf(now))
          while entries.size() > maxEntries do
            val oldest = entries.entrySet().iterator()
            if oldest.hasNext then
              oldest.next()
              oldest.remove()
          true
      }
      Future.successful(acquired)

  override def release(eventId: String): Future[Unit] =
    if eventId != null && eventId.trim.nonEmpty then
      synchronized {
        entries.remove(eventId)
        ()
      }
    Future.unit

  override def hasSeen(eventId: String): Future[Boolean] =
    if eventId == null || eventId.trim.isEmpty then Future.successful(false)
    else
      val seen = synchronized {
        val now = clockSeconds()
        evictExpiredLocked(now)
        val ts = entries.get(eventId)
        if ts == null then false
        else if (now - ts.doubleValue()) >= ttlSeconds.toDouble then
          entries.remove(eventId)
          false
        else true
      }
      Future.successful(seen)

  /** Returns the current count of live unexpired entries in the replay cache. */
  def size: Int = synchronized {
    evictExpiredLocked(clockSeconds())
    entries.size()
  }

/** Disabled replay store that treats every verified webhook delivery as non-duplicate. */
object NoopPaymosReplayStore extends PaymosReplayStore:
  override def tryAcquire(eventId: String): Future[Boolean] =
    if eventId == null || eventId.trim.isEmpty then
      Future.failed(new IllegalArgumentException("eventId must be a non-blank string."))
    else Future.successful(true)
  override def release(eventId: String): Future[Unit] = Future.unit
  override def hasSeen(eventId: String): Future[Boolean] = Future.successful(false)
