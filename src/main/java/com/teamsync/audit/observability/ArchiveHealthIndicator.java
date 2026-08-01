package com.teamsync.audit.observability;

import com.teamsync.audit.archive.ArchiveBufferManager;
import com.teamsync.audit.config.AuditProperties;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;

/**
 * Reports whether the archive is actually moving.
 *
 * <p>Consumer lag alone will not tell you this. Offsets are committed only after a batch reaches
 * the archive, so a few minutes of lag is the normal steady state and lag never reads zero — which
 * makes it a poor alarm. A stalled archive shows up here, as flush age climbing past several
 * times the configured flush interval, well before anything else notices.
 *
 * <p>Reported as {@code DOWN} rather than {@code OUT_OF_SERVICE} so it fails a readiness probe:
 * a pod that cannot write the system of record should stop taking work.
 */
// Ingest-side bean. Absent under the "sealer" profile, which runs as a batch job against
// object storage alone and must not open a Kafka consumer or a search-store connection.
@Profile("!sealer")
@Component("auditArchive")
public class ArchiveHealthIndicator implements HealthIndicator {

    /** Three missed flush windows is slow; beyond that it is broken. */
    private static final int STALE_MULTIPLIER = 3;

    private final AuditMetrics metrics;
    private final ArchiveBufferManager buffers;
    private final Duration flushInterval;

    public ArchiveHealthIndicator(AuditMetrics metrics,
                                  ArchiveBufferManager buffers,
                                  AuditProperties properties) {
        this.metrics = metrics;
        this.buffers = buffers;
        this.flushInterval = properties.archive().flushInterval();
    }

    @Override
    public Health health() {
        Instant lastFlush = metrics.lastFlush();
        Duration sinceFlush = Duration.between(lastFlush, Instant.now());
        Duration threshold = flushInterval.multipliedBy(STALE_MULTIPLIER);

        Health.Builder builder = Health.up();

        // An idle service has nothing to flush, so age alone must not mark it unhealthy — only
        // age *with* records waiting means the archive is genuinely stuck.
        boolean stalled = buffers.hasBufferedRecords() && sinceFlush.compareTo(threshold) > 0;
        if (stalled) {
            builder = Health.down().withDetail("reason",
                    "no successful archive write in %s while %d record(s) are buffered"
                            .formatted(sinceFlush, metrics.bufferedRecords()));
        }

        return builder
                .withDetail("secondsSinceLastFlush", sinceFlush.toSeconds())
                .withDetail("staleAfterSeconds", threshold.toSeconds())
                .withDetail("bufferedRecords", metrics.bufferedRecords())
                .withDetail("bufferedBytes", metrics.bufferedBytes())
                .withDetail("oldestBufferOpenedAt", String.valueOf(buffers.oldestBufferOpenedAt()))
                .build();
    }
}
