package com.teamsync.audit.observability;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.DistributionSummary;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

/**
 * Every meter the service publishes, in one place.
 *
 * <p>The one that matters most is {@code audit.archive.seconds_since_flush}. Consumer lag alone
 * is <b>not</b> a sufficient health signal here: offsets are committed only after a batch is
 * flushed to the archive, so a few minutes of lag is normal and steady-state lag never reads
 * zero. A stalled archive shows up as flush age climbing long before it shows up anywhere else.
 */
@Component
public class AuditMetrics {

    private final Counter received;
    private final Counter archived;
    private final Counter indexed;
    private final Counter deadLettered;
    private final Counter repaired;
    private final Counter masked;
    private final Counter deserialiseFailures;
    private final Counter searchFailures;
    private final Counter searchRetryPublished;
    private final Counter archiveFailures;

    private final Timer archiveFlushTimer;
    private final Timer searchIndexTimer;
    private final DistributionSummary archiveObjectBytes;
    private final DistributionSummary archiveBatchSize;

    private final AtomicLong lastFlushEpochMillis = new AtomicLong(System.currentTimeMillis());
    private final LongAdder bufferedRecords = new LongAdder();
    private final LongAdder bufferedBytes = new LongAdder();

    public AuditMetrics(MeterRegistry registry) {
        this.received = Counter.builder("audit.events.received")
                .description("Events polled from Kafka").register(registry);
        this.archived = Counter.builder("audit.events.archived")
                .description("Events durably written to object storage").register(registry);
        this.indexed = Counter.builder("audit.events.indexed")
                .description("Events written to the search store").register(registry);
        this.deadLettered = Counter.builder("audit.events.dead_lettered")
                .description("Events rejected to the dead-letter topic").register(registry);
        this.repaired = Counter.builder("audit.events.repaired")
                .description("Events accepted after non-fatal repair").register(registry);
        this.masked = Counter.builder("audit.events.masked")
                .description("Events in which at least one value was redacted").register(registry);
        this.deserialiseFailures = Counter.builder("audit.events.deserialise_failures")
                .description("Records that could not be parsed as an audit event").register(registry);
        this.searchFailures = Counter.builder("audit.search.failures")
                .description("Search-store write failures (non-fatal)").register(registry);
        this.searchRetryPublished = Counter.builder("audit.search.retry_published")
                .description("Events parked on the search retry topic").register(registry);
        this.archiveFailures = Counter.builder("audit.archive.failures")
                .description("Archive write failures (fatal: offsets are not committed)")
                .register(registry);

        this.archiveFlushTimer = Timer.builder("audit.archive.flush")
                .description("Time to compress and store one batch").register(registry);
        this.searchIndexTimer = Timer.builder("audit.search.index")
                .description("Time to bulk-write one batch to the search store").register(registry);
        this.archiveObjectBytes = DistributionSummary.builder("audit.archive.object_bytes")
                .description("Compressed size of stored objects").baseUnit("bytes")
                .publishPercentiles(0.5, 0.95).register(registry);
        this.archiveBatchSize = DistributionSummary.builder("audit.archive.batch_records")
                .description("Records per stored object")
                .publishPercentiles(0.5, 0.95).register(registry);

        registry.gauge("audit.archive.seconds_since_flush", this,
                m -> Duration.between(m.lastFlush(), Instant.now()).toSeconds());
        registry.gauge("audit.archive.buffered_records", bufferedRecords, LongAdder::sum);
        registry.gauge("audit.archive.buffered_bytes", bufferedBytes, LongAdder::sum);
    }

    public void recordReceived(int count) {
        received.increment(count);
    }

    public void recordRepaired() {
        repaired.increment();
    }

    public void recordMasked() {
        masked.increment();
    }

    public void recordDeserialiseFailure() {
        deserialiseFailures.increment();
    }

    public void recordDeadLettered() {
        deadLettered.increment();
    }

    public void recordArchived(int records, long bytes, Duration took) {
        archived.increment(records);
        archiveObjectBytes.record(bytes);
        archiveBatchSize.record(records);
        archiveFlushTimer.record(took);
        lastFlushEpochMillis.set(System.currentTimeMillis());
    }

    public void recordArchiveFailure() {
        archiveFailures.increment();
    }

    public void recordIndexed(int records, Duration took) {
        indexed.increment(records);
        searchIndexTimer.record(took);
    }

    public void recordSearchFailure() {
        searchFailures.increment();
    }

    public void recordSearchRetryPublished(int count) {
        searchRetryPublished.increment(count);
    }

    public void bufferAdded(long bytes) {
        bufferedRecords.increment();
        bufferedBytes.add(bytes);
    }

    public void bufferDrained(long records, long bytes) {
        bufferedRecords.add(-records);
        bufferedBytes.add(-bytes);
    }

    public Instant lastFlush() {
        return Instant.ofEpochMilli(lastFlushEpochMillis.get());
    }

    public long bufferedBytes() {
        return bufferedBytes.sum();
    }

    public long bufferedRecords() {
        return bufferedRecords.sum();
    }
}
