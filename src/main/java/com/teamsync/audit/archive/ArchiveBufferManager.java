package com.teamsync.audit.archive;

import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.domain.AuditEvent;
import com.teamsync.audit.observability.AuditMetrics;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Buffers records per partition and flushes them to the archive as whole objects.
 *
 * <p><b>Why buffer at all.</b> One object per event is unaffordable: at a thousand events per
 * second that is 86 million objects a day, which no object store's metadata layer enjoys and no
 * query engine can list. But flushing once per poll is equally wrong in the other direction — a
 * poll splits across every partition the pod owns, so at low volume each partition contributes a
 * handful of records and you get useless kilobyte files. Hence three triggers (count, size, age),
 * whichever fires first, which keeps object size sane from a hundred events per second to a
 * hundred thousand.
 *
 * <p><b>Threading.</b> A partition is owned by exactly one consumer thread, and every entry point
 * here runs on that thread — during a batch, on a container idle event, or on revocation. The
 * map is concurrent only because different threads own different partitions; a single buffer is
 * never touched by two threads, so there is no locking and none should be introduced.
 *
 * <p><b>Offsets.</b> Nothing is committable until it is in the archive. On failure the buffer is
 * discarded and the consumer is rewound to the buffer's first offset — not merely to the start of
 * the current batch, since a buffer typically spans several polls. Getting that wrong would drop
 * everything buffered before the failing poll.
 */
// Ingest-side bean. Absent under the "sealer" profile, which runs as a batch job against
// object storage alone and must not open a Kafka consumer or a search-store connection.
@Profile("!sealer")
@Component
public class ArchiveBufferManager {

    private static final Logger log = LoggerFactory.getLogger(ArchiveBufferManager.class);

    /** Rough per-record overhead: field names, punctuation, and the fixed columns. */
    private static final int BASE_RECORD_BYTES = 420;

    private final Map<TopicPartition, PartitionBuffer> buffers = new ConcurrentHashMap<>();

    /**
     * Highest offset seen per partition, whatever happened to it — archived, buffered, or
     * dead-lettered. Combined with the buffer's first offset this yields the commit watermark;
     * see {@link #committableOffsets()}.
     */
    private final Map<TopicPartition, Long> lastProcessed = new ConcurrentHashMap<>();

    private final ArchiveWriter writer;
    private final AuditMetrics metrics;
    private final AuditProperties.Archive config;

    public ArchiveBufferManager(ArchiveWriter writer, AuditMetrics metrics, AuditProperties properties) {
        this.writer = writer;
        this.metrics = metrics;
        this.config = properties.archive();
    }

    /**
     * Records that an offset has been dealt with by some route other than the archive — a
     * dead-lettered or unparseable record.
     *
     * <p>Without this the commit watermark could never move past a poison record: a batch made
     * entirely of invalid events would buffer nothing, flush nothing, and the consumer would
     * re-read the same records forever.
     */
    public void noteProcessed(TopicPartition partition, long offset) {
        lastProcessed.merge(partition, offset, Math::max);
    }

    /**
     * Adds one record, flushing first if it cannot join the open buffer and again afterwards if a
     * trigger has fired.
     */
    public void append(TopicPartition partition, AuditEvent event, long offset)
            throws ArchiveWriteException {

        lastProcessed.merge(partition, offset, Math::max);

        PartitionBuffer buffer = buffers.computeIfAbsent(partition, p -> new PartitionBuffer());
        Instant now = Instant.now();
        Instant recordTime = event.ingestedAt() != null ? event.ingestedAt() : now;

        // An object must never straddle an hour, or a query pruned to hour=15 would silently
        // miss records sitting in the hour=14 file.
        if (buffer.crossesHourBoundary(recordTime)) {
            flush(partition, buffer);
        }

        int estimate = estimateBytes(event);
        buffer.append(event, offset, now, estimate);
        metrics.bufferAdded(estimate);

        if (buffer.shouldFlush(config.flushRecordCount(), config.flushBytes(),
                config.flushInterval(), now)) {
            flush(partition, buffer);
        } else {
            enforceMemoryCeiling();
        }
    }

    /** Flushes buffers whose age trigger has fired. Called on container idle events. */
    public void flushDue(Collection<TopicPartition> partitions) throws ArchiveWriteException {
        Instant now = Instant.now();
        for (TopicPartition partition : partitions) {
            PartitionBuffer buffer = buffers.get(partition);
            if (buffer != null && buffer.shouldFlush(config.flushRecordCount(),
                    config.flushBytes(), config.flushInterval(), now)) {
                flush(partition, buffer);
            }
        }
    }

    /**
     * Flushes everything for the given partitions regardless of trigger. Used on revocation and
     * shutdown so a rebalance does not force the next owner to redo work already done here.
     */
    public void flushAll(Collection<TopicPartition> partitions) throws ArchiveWriteException {
        for (TopicPartition partition : partitions) {
            PartitionBuffer buffer = buffers.get(partition);
            if (buffer != null && !buffer.isEmpty()) {
                flush(partition, buffer);
            }
        }
    }

    private void flush(TopicPartition partition, PartitionBuffer buffer) throws ArchiveWriteException {
        if (buffer.isEmpty()) {
            return;
        }

        int records = buffer.size();
        long bytes = buffer.estimatedBytes();
        long start = System.nanoTime();

        try {
            ArchiveWriteResultHolder result = new ArchiveWriteResultHolder(
                    writer.write(partition.partition(), buffer.firstOffset(), buffer.lastOffset(),
                            buffer.windowStart(), List.copyOf(buffer.records())));

            metrics.recordArchived(records, result.value().compressedBytes(),
                    Duration.ofNanos(System.nanoTime() - start));
            metrics.bufferDrained(records, bytes);
            buffer.reset();

        } catch (ArchiveWriteException e) {
            metrics.recordArchiveFailure();
            throw e;
        }
    }

    /**
     * The commit watermark for each partition: the offset of the oldest record not yet durably
     * stored, or one past the last record if everything is stored.
     *
     * <p>Committing the first buffered offset — rather than the last archived one — is what keeps
     * buffering safe. It says "everything below this is either in the archive or in the
     * dead-letter topic", so a crash redelivers exactly the buffered window and nothing else.
     */
    public Map<TopicPartition, OffsetAndMetadata> committableOffsets(Collection<TopicPartition> owned) {
        Map<TopicPartition, OffsetAndMetadata> offsets = new HashMap<>();

        // Scoped to the calling consumer's own assignment. This bean is shared by every listener
        // thread in the container, and a thread committing a partition it does not own would be
        // rejected by the broker.
        for (TopicPartition partition : owned) {
            Long highest = lastProcessed.get(partition);
            if (highest == null) {
                continue;
            }
            PartitionBuffer buffer = buffers.get(partition);
            long watermark = (buffer == null || buffer.isEmpty()) ? highest + 1 : buffer.firstOffset();
            if (watermark > 0) {
                offsets.put(partition, new OffsetAndMetadata(watermark));
            }
        }

        return offsets;
    }

    /**
     * After an archive failure: the offsets the consumer must be rewound to, and the buffers are
     * dropped.
     *
     * <p>The rewind target is each buffer's <i>first</i> offset, not the start of the failing
     * poll. A buffer usually spans several polls, so seeking only to the current batch would
     * leave everything buffered beforehand unreachable — a silent hole in the audit trail, which
     * is precisely the failure this service exists to prevent.
     */
    public Map<TopicPartition, Long> rewindTargetsAndDiscard(Collection<TopicPartition> owned) {
        Map<TopicPartition, Long> targets = new HashMap<>();
        for (TopicPartition partition : owned) {
            PartitionBuffer buffer = buffers.get(partition);
            if (buffer != null && !buffer.isEmpty()) {
                targets.put(partition, buffer.firstOffset());
                metrics.bufferDrained(buffer.size(), buffer.estimatedBytes());
                buffer.reset();
            }
        }
        // Roll the processed marker back too, so the watermark cannot run ahead of what will
        // actually be redelivered.
        targets.forEach((partition, offset) -> lastProcessed.put(partition, offset - 1));
        return targets;
    }

    /** Forgets partitions this pod no longer owns, so a stale buffer cannot leak into a rebalance. */
    public void forget(Collection<TopicPartition> partitions) {
        for (TopicPartition partition : partitions) {
            PartitionBuffer buffer = buffers.remove(partition);
            if (buffer != null && !buffer.isEmpty()) {
                metrics.bufferDrained(buffer.size(), buffer.estimatedBytes());
                log.warn("discarded {} unflushed records for revoked {}; they will be redelivered",
                        buffer.size(), partition);
            }
            lastProcessed.remove(partition);
        }
    }

    public boolean hasBufferedRecords() {
        return buffers.values().stream().anyMatch(b -> !b.isEmpty());
    }

    public Instant oldestBufferOpenedAt() {
        return buffers.values().stream()
                .map(PartitionBuffer::openedAt)
                .filter(java.util.Objects::nonNull)
                .min(Instant::compareTo)
                .orElse(null);
    }

    /**
     * Back-pressure. If replicas scale down, one pod can end up owning every partition and the
     * per-partition ceilings alone would allow far more heap than intended. Flushing the largest
     * buffer trades a slightly undersized object for staying alive.
     */
    private void enforceMemoryCeiling() throws ArchiveWriteException {
        if (metrics.bufferedBytes() <= config.maxTotalBufferBytes()) {
            return;
        }

        List<Map.Entry<TopicPartition, PartitionBuffer>> bySize = new ArrayList<>(buffers.entrySet());
        bySize.sort((a, b) -> Long.compare(b.getValue().estimatedBytes(), a.getValue().estimatedBytes()));

        for (Map.Entry<TopicPartition, PartitionBuffer> entry : bySize) {
            if (metrics.bufferedBytes() <= config.maxTotalBufferBytes()) {
                return;
            }
            if (!entry.getValue().isEmpty()) {
                log.info("buffer ceiling {} bytes exceeded; flushing {} early",
                        config.maxTotalBufferBytes(), entry.getKey());
                flush(entry.getKey(), entry.getValue());
            }
        }
    }

    private static int estimateBytes(AuditEvent event) {
        int size = BASE_RECORD_BYTES;
        size += mapSize(event.before());
        size += mapSize(event.after());
        if (event.metadata() != null) {
            for (Map.Entry<String, String> entry : event.metadata().entrySet()) {
                size += entry.getKey().length() + (entry.getValue() == null ? 4 : entry.getValue().length());
            }
        }
        size += length(event.userAgent()) + length(event.resourceName()) + length(event.failureReason());
        return size;
    }

    private static int mapSize(Map<String, Object> map) {
        if (map == null || map.isEmpty()) {
            return 0;
        }
        int size = 0;
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            size += entry.getKey().length() + 4;
            size += entry.getValue() == null ? 4 : String.valueOf(entry.getValue()).length();
        }
        return size;
    }

    private static int length(String value) {
        return value == null ? 0 : value.length();
    }

    /** Narrow holder so the try block stays readable. */
    private record ArchiveWriteResultHolder(ArchiveWriter.ArchiveWriteResult value) {
    }
}
