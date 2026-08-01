package com.teamsync.audit.ingest;

import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.observability.AuditMetrics;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.header.internals.RecordHeader;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Routes records that cannot be processed to the dead-letter topic, and events the search store
 * refused to the retry topic.
 *
 * <p>The original bytes are republished untouched, with the diagnosis in headers. Rewriting the
 * payload into some "error envelope" would destroy the one artefact needed to reproduce the
 * failure.
 *
 * <p><b>The dead-letter topic holds unmasked data</b> — masking happens after validation, so a
 * record rejected at parse time was never redacted. It therefore needs the same access controls
 * and the same short retention as the raw ingest topic, not the looser treatment dead-letter
 * queues usually get.
 */
// Ingest-side bean. Absent under the "sealer" profile, which runs as a batch job against
// object storage alone and must not open a Kafka consumer or a search-store connection.
@Profile("!sealer")
@Component
public class DeadLetterPublisher {

    private static final Logger log = LoggerFactory.getLogger(DeadLetterPublisher.class);

    public static final String HEADER_REASON = "x-audit-failure-reason";
    public static final String HEADER_STAGE = "x-audit-failure-stage";
    public static final String HEADER_SOURCE_TOPIC = "x-audit-source-topic";
    public static final String HEADER_SOURCE_PARTITION = "x-audit-source-partition";
    public static final String HEADER_SOURCE_OFFSET = "x-audit-source-offset";
    public static final String HEADER_FAILED_AT = "x-audit-failed-at";
    public static final String HEADER_EXCEPTION = "x-audit-exception";

    /** Longest a header value may be; broker request size is finite and stack traces are not. */
    private static final int MAX_HEADER_LENGTH = 4_000;

    private final KafkaTemplate<String, byte[]> kafka;
    private final AuditProperties.Topics topics;
    private final AuditMetrics metrics;

    public DeadLetterPublisher(KafkaTemplate<String, byte[]> kafka,
                               AuditProperties properties,
                               AuditMetrics metrics) {
        this.kafka = kafka;
        this.topics = properties.topics();
        this.metrics = metrics;
    }

    /**
     * Publishes synchronously. The caller commits the source offset immediately afterwards, so
     * returning before the record is durable would risk losing it entirely on a crash — the one
     * outcome an audit pipeline must never produce.
     *
     * @throws DeadLetterPublishException if the record could not be parked, which the caller must
     *                                    treat as fatal to the poll rather than skipping the record
     */
    public void publish(ConsumerRecord<String, byte[]> record, Stage stage, String reason,
                        Throwable cause) throws DeadLetterPublishException {

        ProducerRecord<String, byte[]> outgoing =
                new ProducerRecord<>(topics.deadLetter(), record.key(), record.value());

        outgoing.headers().add(header(HEADER_STAGE, stage.name()));
        outgoing.headers().add(header(HEADER_REASON, reason));
        outgoing.headers().add(header(HEADER_SOURCE_TOPIC, record.topic()));
        outgoing.headers().add(header(HEADER_SOURCE_PARTITION, Integer.toString(record.partition())));
        outgoing.headers().add(header(HEADER_SOURCE_OFFSET, Long.toString(record.offset())));
        outgoing.headers().add(header(HEADER_FAILED_AT, Instant.now().toString()));
        if (cause != null) {
            outgoing.headers().add(header(HEADER_EXCEPTION,
                    cause.getClass().getName() + ": " + cause.getMessage()));
        }

        // Preserve whatever the producer set, so correlation ids survive into the dead letter.
        record.headers().forEach(existing -> {
            if (!existing.key().startsWith("x-audit-")) {
                outgoing.headers().add(existing);
            }
        });

        try {
            kafka.send(outgoing).get(30, TimeUnit.SECONDS);
            metrics.recordDeadLettered();
            log.warn("dead-lettered {}-{}@{} at stage {}: {}",
                    record.topic(), record.partition(), record.offset(), stage, reason);

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new DeadLetterPublishException("interrupted while dead-lettering", e);
        } catch (ExecutionException | TimeoutException e) {
            throw new DeadLetterPublishException("could not publish to " + topics.deadLetter(), e);
        }
    }

    /**
     * Parks events the search store rejected. Fire-and-forget on purpose: the archive already has
     * them, so the index can be rebuilt from object storage even if this send is lost.
     */
    public void publishSearchRetry(String key, byte[] payload, String reason) {
        ProducerRecord<String, byte[]> outgoing =
                new ProducerRecord<>(topics.searchRetry(), key, payload);
        outgoing.headers().add(header(HEADER_REASON, reason));
        outgoing.headers().add(header(HEADER_FAILED_AT, Instant.now().toString()));

        kafka.send(outgoing).whenComplete((result, error) -> {
            if (error != null) {
                metrics.recordSearchFailure();
                log.error("could not park event on {} — it remains recoverable from the archive",
                        topics.searchRetry(), error);
            }
        });
    }

    private static Header header(String key, String value) {
        String bounded = value == null ? "" : value;
        if (bounded.length() > MAX_HEADER_LENGTH) {
            bounded = bounded.substring(0, MAX_HEADER_LENGTH) + "…[truncated]";
        }
        return new RecordHeader(key, bounded.getBytes(StandardCharsets.UTF_8));
    }

    /** Where in the pipeline the record failed. */
    public enum Stage {
        DESERIALISE,
        VALIDATE,
        ARCHIVE
    }

    /** Failure to park a record; fatal, because the alternative is silent loss. */
    public static class DeadLetterPublishException extends Exception {
        public DeadLetterPublishException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
