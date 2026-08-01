package com.teamsync.audit.archive;

import com.teamsync.audit.domain.AuditEvent;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Accumulates the records of a single Kafka partition until they are worth writing as one object.
 *
 * <p><b>Threading:</b> every method is called from the one consumer thread that owns this
 * partition — during a batch, on a container idle event, or on partition revocation. Kafka
 * guarantees a partition has exactly one owning thread, so no synchronisation is needed here and
 * none should be added.
 */
final class PartitionBuffer {

    private final List<AuditEvent> records = new ArrayList<>();

    private long firstOffset = -1;
    private long lastOffset = -1;
    private long estimatedBytes;
    private Instant openedAt;
    private Instant windowStart;
    private long hourBucket = -1;

    boolean isEmpty() {
        return records.isEmpty();
    }

    int size() {
        return records.size();
    }

    long estimatedBytes() {
        return estimatedBytes;
    }

    long firstOffset() {
        return firstOffset;
    }

    long lastOffset() {
        return lastOffset;
    }

    Instant windowStart() {
        return windowStart;
    }

    List<AuditEvent> records() {
        return records;
    }

    /**
     * True when this record cannot join the current buffer because it belongs to a different UTC
     * hour. The caller must flush first, otherwise the object would straddle two
     * {@code hour=} partitions and break query pruning.
     */
    boolean crossesHourBoundary(Instant recordTime) {
        return !records.isEmpty() && ArchiveObjectKey.hourBucket(recordTime) != hourBucket;
    }

    void append(AuditEvent event, long offset, Instant now, int sizeEstimate) {
        if (records.isEmpty()) {
            firstOffset = offset;
            openedAt = now;
            windowStart = event.ingestedAt() != null ? event.ingestedAt() : now;
            hourBucket = ArchiveObjectKey.hourBucket(windowStart);
        }
        records.add(event);
        lastOffset = offset;
        estimatedBytes += sizeEstimate;
    }

    /** Whichever trigger fires first wins; see {@code AuditProperties.Archive}. */
    boolean shouldFlush(int maxRecords, long maxBytes, Duration maxAge, Instant now) {
        if (records.isEmpty()) {
            return false;
        }
        return records.size() >= maxRecords
                || estimatedBytes >= maxBytes
                || Duration.between(openedAt, now).compareTo(maxAge) >= 0;
    }

    /** Snapshot for writing, then reset. Called only after the object is safely stored. */
    void reset() {
        records.clear();
        firstOffset = -1;
        lastOffset = -1;
        estimatedBytes = 0;
        openedAt = null;
        windowStart = null;
        hourBucket = -1;
    }

    Instant openedAt() {
        return openedAt;
    }
}
