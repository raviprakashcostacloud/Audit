package com.teamsync.audit.ingest;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.ObjectReader;
import com.teamsync.audit.archive.ArchiveBufferManager;
import com.teamsync.audit.archive.ArchiveWriteException;
import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.config.JacksonConfig;
import com.teamsync.audit.config.KafkaConfig;
import com.teamsync.audit.domain.AuditEvent;
import com.teamsync.audit.masking.MaskingService;
import com.teamsync.audit.observability.AuditMetrics;
import com.teamsync.audit.search.AuditSearchStore;
import com.teamsync.audit.search.SearchStoreException;
import com.teamsync.audit.validation.AuditEventValidator;
import com.teamsync.audit.validation.ValidationResult;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.RebalanceInProgressException;
import org.apache.kafka.common.errors.WakeupException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.event.EventListener;
import org.springframework.kafka.event.ListenerContainerIdleEvent;
import org.springframework.kafka.listener.ListenerExecutionFailedException;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The ingest pipeline: parse, validate, mask, archive, index, commit.
 *
 * <h2>The rule that shapes everything here</h2>
 * The object archive is the system of record; the search store is a cache that can be rebuilt
 * from it. So the two sinks get deliberately different failure handling:
 *
 * <ul>
 *   <li><b>Archive fails</b> → do not commit, rewind, retry. Losing an archived event is a
 *       compliance breach.</li>
 *   <li><b>Search fails</b> → park on the retry topic, commit anyway, carry on. Blocking a
 *       compliance archive because a convenience index is unavailable would be backwards.</li>
 * </ul>
 *
 * <h2>Threading</h2>
 * Every method runs on a consumer thread — the batch callback, the idle event, and rebalance
 * callbacks alike. Kafka gives each partition to exactly one thread, so per-partition state needs
 * no synchronisation. All shared state is scoped by {@code consumer.assignment()} because a
 * single bean serves every thread in the container.
 */
// Ingest-side bean. Absent under the "sealer" profile, which runs as a batch job against
// object storage alone and must not open a Kafka consumer or a search-store connection.
@Profile("!sealer")
@Component
public class AuditEventListener {

    private static final Logger log = LoggerFactory.getLogger(AuditEventListener.class);

    /** Pause after an archive failure so a persistent outage does not become a hot retry loop. */
    private static final Duration ARCHIVE_FAILURE_BACKOFF = Duration.ofSeconds(5);

    private static final Duration COMMIT_TIMEOUT = Duration.ofSeconds(30);

    private final ObjectReader eventReader;
    private final ObjectMapper mapper;
    private final AuditEventValidator validator;
    private final MaskingService masking;
    private final ArchiveBufferManager archive;
    private final AuditSearchStore searchStore;
    private final DeadLetterPublisher deadLetters;
    private final AuditMetrics metrics;
    private final AuditProperties.Limits limits;
    private final boolean searchEnabled;

    public AuditEventListener(@Qualifier(JacksonConfig.AUDIT_MAPPER) ObjectMapper mapper,
                              AuditEventValidator validator,
                              MaskingService masking,
                              ArchiveBufferManager archive,
                              AuditSearchStore searchStore,
                              DeadLetterPublisher deadLetters,
                              AuditMetrics metrics,
                              AuditProperties properties) {
        this.mapper = mapper;
        this.eventReader = mapper.readerFor(AuditEvent.class);
        this.validator = validator;
        this.masking = masking;
        this.archive = archive;
        this.searchStore = searchStore;
        this.deadLetters = deadLetters;
        this.metrics = metrics;
        this.limits = properties.limits();
        this.searchEnabled = properties.search().enabled();
    }

    @KafkaListener(
            topics = "${audit.topics.events}",
            containerFactory = KafkaConfig.LISTENER_FACTORY,
            // Off under the sealer profile: that process reads object storage only and must never
            // join the consumer group, or it would take partitions away from the ingest pods.
            autoStartup = "${audit.ingest.enabled:true}",
            id = "audit-ingest")
    public void onBatch(List<ConsumerRecord<String, byte[]>> records, Consumer<?, ?> consumer) {
        if (records.isEmpty()) {
            return;
        }
        metrics.recordReceived(records.size());

        List<AuditEvent> indexable = new ArrayList<>(records.size());
        Set<TopicPartition> touched = new HashSet<>();

        try {
            for (ConsumerRecord<String, byte[]> record : records) {
                TopicPartition partition = new TopicPartition(record.topic(), record.partition());
                touched.add(partition);

                AuditEvent accepted = process(record, partition);
                if (accepted != null) {
                    indexable.add(accepted);
                }
            }

            index(indexable);
            commit(consumer);

        } catch (ArchiveWriteException e) {
            recoverFromArchiveFailure(consumer, e);

        } catch (DeadLetterPublisher.DeadLetterPublishException e) {
            // The record is bad *and* it cannot be parked. Skipping it would drop an audit record
            // without a trace, so refuse to make progress and let redelivery retry.
            log.error("cannot reach the dead-letter topic; halting this batch to avoid silent loss", e);
            throw new ListenerExecutionFailedException("dead-letter topic unavailable", e);
        }
    }

    /**
     * @return the event to index, or {@code null} if the record was dead-lettered
     */
    private AuditEvent process(ConsumerRecord<String, byte[]> record, TopicPartition partition)
            throws ArchiveWriteException, DeadLetterPublisher.DeadLetterPublishException {

        byte[] payload = record.value();

        if (payload == null || payload.length == 0) {
            archive.noteProcessed(partition, record.offset());
            deadLetters.publish(record, DeadLetterPublisher.Stage.DESERIALISE,
                    "record value is null or empty", null);
            return null;
        }

        if (payload.length > limits.maxEventBytes()) {
            archive.noteProcessed(partition, record.offset());
            deadLetters.publish(record, DeadLetterPublisher.Stage.DESERIALISE,
                    "record is %d bytes, limit is %d".formatted(payload.length, limits.maxEventBytes()),
                    null);
            return null;
        }

        AuditEvent parsed;
        try {
            parsed = eventReader.readValue(payload);
        } catch (Exception e) {
            metrics.recordDeserialiseFailure();
            archive.noteProcessed(partition, record.offset());
            deadLetters.publish(record, DeadLetterPublisher.Stage.DESERIALISE,
                    "payload is not a valid audit event", e);
            return null;
        }

        // The broker's own timestamp, not the producer's: producer clocks drift, and this is the
        // value everything downstream sorts and troubleshoots by.
        AuditEvent stamped = parsed.withIngestedAt(Instant.ofEpochMilli(record.timestamp()));

        ValidationResult validation = validator.validate(stamped);
        if (!validation.isValid()) {
            archive.noteProcessed(partition, record.offset());
            deadLetters.publish(record, DeadLetterPublisher.Stage.VALIDATE,
                    validation.describeViolations(), null);
            return null;
        }

        if (validation.wasRepaired()) {
            metrics.recordRepaired();
            log.debug("repaired event {}: {}", validation.event().eventId(), validation.repairs());
        }

        AuditEvent masked = masking.mask(validation.event());
        if (masked != validation.event()) {
            metrics.recordMasked();
        }

        // Buffered, not yet durable. The offset only becomes committable once the buffer is
        // flushed — see ArchiveBufferManager#committableOffsets.
        archive.append(partition, masked, record.offset());
        return masked;
    }

    /**
     * Best effort by design. A failure here is parked and the pipeline continues, because every
     * one of these events is already in the archive and the index can be rebuilt from it.
     */
    private void index(List<AuditEvent> events) {
        if (!searchEnabled || events.isEmpty()) {
            return;
        }

        long start = System.nanoTime();
        try {
            int written = searchStore.upsertAll(events);
            metrics.recordIndexed(written, Duration.ofNanos(System.nanoTime() - start));

        } catch (SearchStoreException e) {
            metrics.recordSearchFailure();
            log.warn("search store rejected {} events; parking them for retry. "
                    + "The archive is unaffected.", events.size(), e);
            parkForRetry(events, e.getMessage());

        } catch (RuntimeException e) {
            metrics.recordSearchFailure();
            log.error("unexpected search-store failure for {} events; parking them for retry",
                    events.size(), e);
            parkForRetry(events, e.toString());
        }
    }

    private void parkForRetry(List<AuditEvent> events, String reason) {
        int parked = 0;
        for (AuditEvent event : events) {
            try {
                deadLetters.publishSearchRetry(event.partitionKey(),
                        mapper.writeValueAsBytes(event), reason);
                parked++;
            } catch (Exception e) {
                // Still not lost: the archive holds it, and a rebuild will pick it up.
                log.error("could not park event {} for search retry", event.eventId(), e);
            }
        }
        metrics.recordSearchRetryPublished(parked);
    }

    private void commit(Consumer<?, ?> consumer) {
        Map<TopicPartition, OffsetAndMetadata> offsets =
                archive.committableOffsets(consumer.assignment());
        if (offsets.isEmpty()) {
            return;
        }
        try {
            consumer.commitSync(offsets, COMMIT_TIMEOUT);
        } catch (RebalanceInProgressException e) {
            // Harmless: the new owner will resume from the last successful commit and redelivery
            // is idempotent at both sinks.
            log.debug("commit skipped, rebalance in progress");
        } catch (WakeupException e) {
            throw e;
        } catch (RuntimeException e) {
            log.warn("offset commit failed; records will be redelivered and overwritten in place", e);
        }
    }

    /**
     * Rewinds to the start of every buffered window, not just the failing batch.
     *
     * <p>A buffer normally spans several polls, so seeking only to the current batch would leave
     * everything buffered beforehand unreachable — a silent hole in the trail, which is exactly
     * the failure this service exists to prevent.
     */
    private void recoverFromArchiveFailure(Consumer<?, ?> consumer, ArchiveWriteException failure) {
        Map<TopicPartition, Long> rewinds = archive.rewindTargetsAndDiscard(consumer.assignment());

        log.error("archive write failed; rewinding {} partition(s) and retrying. "
                + "No offsets were committed, so nothing is lost.", rewinds.size(), failure);

        rewinds.forEach((partition, offset) -> {
            try {
                consumer.seek(partition, offset);
                log.warn("rewound {} to offset {}", partition, offset);
            } catch (RuntimeException e) {
                log.error("could not rewind {}; it will resume from the last commit", partition, e);
            }
        });

        // Sleeping on the consumer thread is safe while it stays well under max.poll.interval.ms,
        // and it keeps a persistent object-store outage from becoming a hot loop.
        try {
            Thread.sleep(ARCHIVE_FAILURE_BACKOFF.toMillis());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Age-based flush.
     *
     * <p>Published on the consumer thread, which is the entire reason the time trigger needs no
     * scheduler and therefore no locking: a partition's buffer is still only ever touched by the
     * thread that owns it. A separate timer thread would have forced synchronisation on the hot
     * path for the sake of a once-every-few-minutes event.
     */
    @EventListener
    public void onIdle(ListenerContainerIdleEvent event) {
        Consumer<?, ?> consumer = event.getConsumer();
        if (consumer == null) {
            return;
        }

        Set<TopicPartition> owned = consumer.assignment();
        if (owned.isEmpty()) {
            return;
        }

        try {
            archive.flushDue(owned);
            commit(consumer);
        } catch (ArchiveWriteException e) {
            recoverFromArchiveFailure(consumer, e);
        } catch (RuntimeException e) {
            log.error("idle flush failed", e);
        }
    }
}
