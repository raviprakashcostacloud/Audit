package com.teamsync.audit.ingest;

import com.teamsync.audit.archive.ArchiveBufferManager;
import com.teamsync.audit.archive.ArchiveWriteException;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.listener.ConsumerAwareRebalanceListener;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Collection;
import java.util.Map;

/**
 * Flushes buffered records before a partition changes hands.
 *
 * <p>Without this a rebalance would simply drop whatever is buffered and force the next owner to
 * redo the work. Nothing would be lost — the offsets were never committed — but a rolling deploy
 * would repeatedly re-read the same records, and under load that turns a routine restart into a
 * visible lag spike.
 *
 * <p>All three callbacks run on the consumer thread, so buffers are still only ever touched by
 * their owning thread.
 */
// Ingest-side bean. Absent under the "sealer" profile, which runs as a batch job against
// object storage alone and must not open a Kafka consumer or a search-store connection.
@Profile("!sealer")
@Component
public class AuditRebalanceListener implements ConsumerAwareRebalanceListener {

    private static final Logger log = LoggerFactory.getLogger(AuditRebalanceListener.class);

    private static final Duration COMMIT_TIMEOUT = Duration.ofSeconds(30);

    private final ArchiveBufferManager archive;

    public AuditRebalanceListener(ArchiveBufferManager archive) {
        this.archive = archive;
    }

    @Override
    public void onPartitionsRevokedBeforeCommit(Consumer<?, ?> consumer,
                                                Collection<TopicPartition> partitions) {
        if (partitions.isEmpty()) {
            return;
        }

        try {
            archive.flushAll(partitions);

            Map<TopicPartition, OffsetAndMetadata> offsets = archive.committableOffsets(partitions);
            if (!offsets.isEmpty()) {
                consumer.commitSync(offsets, COMMIT_TIMEOUT);
                log.info("flushed and committed {} partition(s) before revocation", offsets.size());
            }

        } catch (ArchiveWriteException e) {
            // Not fatal here: the offsets stay uncommitted, so the next owner replays the window
            // from the last successful commit. Correctness is preserved, work is repeated.
            log.error("could not flush before revocation; the new owner will replay these records", e);
        } catch (RuntimeException e) {
            log.error("commit before revocation failed; records will be replayed", e);
        }
    }

    @Override
    public void onPartitionsRevokedAfterCommit(Consumer<?, ?> consumer,
                                               Collection<TopicPartition> partitions) {
        // Drop any state for partitions this pod no longer owns, so a stale buffer can never be
        // mistaken for live data if the partition comes back later.
        archive.forget(partitions);
    }

    @Override
    public void onPartitionsAssigned(Consumer<?, ?> consumer, Collection<TopicPartition> partitions) {
        if (!partitions.isEmpty()) {
            log.info("assigned {} partition(s): {}", partitions.size(), partitions);
        }
    }

    @Override
    public void onPartitionsLost(Consumer<?, ?> consumer, Collection<TopicPartition> partitions) {
        // Lost, not revoked: another consumer may already own these. Committing or flushing now
        // would race with the new owner, so discard and let redelivery sort it out.
        log.warn("lost {} partition(s) without a clean revocation; discarding their buffers", partitions.size());
        archive.forget(partitions);
    }
}
