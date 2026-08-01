package com.teamsync.audit.search;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import com.mongodb.MongoBulkWriteException;
import com.mongodb.bulk.BulkWriteError;
import com.mongodb.client.model.Filters;
import com.mongodb.client.model.IndexOptions;
import com.mongodb.client.model.Indexes;
import com.mongodb.client.model.InsertOneModel;
import com.mongodb.client.model.WriteModel;
import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.config.JacksonConfig;
import com.teamsync.audit.domain.AuditEvent;
import org.bson.Document;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * MongoDB-backed search index.
 *
 * <p>Three decisions worth explaining, because each was chosen against a more obvious
 * alternative:
 *
 * <ul>
 *   <li><b>Regular collections, not time-series collections.</b> Time-series compresses better,
 *       but does not support the upsert semantics this relies on for deduplication. Correctness
 *       under redelivery outweighs the storage saving.</li>
 *   <li><b>Monthly collections dropped whole, not a TTL index.</b> A TTL index would delete tens
 *       of millions of documents a day, burning CPU and leaving fragmented storage that is slow
 *       to reclaim. Dropping a collection is instant and returns the space immediately.</li>
 *   <li><b>{@code before}/{@code after} stored as JSON strings.</b> Mongo field names cannot
 *       contain dots or leading dollars, and an arbitrary entity diff certainly will. Storing the
 *       payload as text sidesteps the whole class of problem and costs nothing — nobody queries
 *       inside a diff, they read it after finding the record.</li>
 * </ul>
 */
// Ingest-side bean. Absent under the "sealer" profile, which runs as a batch job against
// object storage alone and must not open a Kafka consumer or a search-store connection.
@Profile("!sealer")
@Component
public class MongoAuditSearchStore implements AuditSearchStore {

    private static final Logger log = LoggerFactory.getLogger(MongoAuditSearchStore.class);

    private static final int DUPLICATE_KEY = 11000;

    private static final DateTimeFormatter MONTH = DateTimeFormatter.ofPattern("yyyy_MM")
            .withZone(ZoneOffset.UTC);

    private final MongoTemplate mongo;
    private final ObjectMapper mapper;
    private final AuditProperties.Search config;

    /** Collections whose indexes are known to exist, so the check runs once per month, not per batch. */
    private final Set<String> initialisedCollections = ConcurrentHashMap.newKeySet();

    public MongoAuditSearchStore(MongoTemplate mongo,
                                 @Qualifier(JacksonConfig.AUDIT_MAPPER) ObjectMapper mapper,
                                 AuditProperties properties) {
        this.mongo = mongo;
        this.mapper = mapper;
        this.config = properties.search();
    }

    @Override
    public int upsertAll(List<AuditEvent> events) throws SearchStoreException {
        if (events.isEmpty()) {
            return 0;
        }

        // A batch can straddle a month boundary, so group before writing.
        Map<String, List<AuditEvent>> byCollection = new LinkedHashMap<>();
        for (AuditEvent event : events) {
            byCollection.computeIfAbsent(collectionFor(event), k -> new ArrayList<>()).add(event);
        }

        int written = 0;
        for (Map.Entry<String, List<AuditEvent>> entry : byCollection.entrySet()) {
            written += writeTo(entry.getKey(), entry.getValue());
        }
        return written;
    }

    private int writeTo(String collection, List<AuditEvent> events) throws SearchStoreException {
        ensureIndexes(collection);

        List<WriteModel<Document>> operations = new ArrayList<>(events.size());
        for (AuditEvent event : events) {
            operations.add(new InsertOneModel<>(toDocument(event)));
        }

        try {
            // Unordered so one duplicate does not abort the rest of the batch.
            var options = new com.mongodb.client.model.BulkWriteOptions().ordered(false);
            var result = mongo.getCollection(collection).bulkWrite(operations, options);
            return result.getInsertedCount();

        } catch (MongoBulkWriteException e) {
            // A duplicate key means this exact event is already indexed — which is the expected
            // outcome of a redelivery, not an error. Anything else is a real failure.
            List<BulkWriteError> genuine = e.getWriteErrors().stream()
                    .filter(error -> error.getCode() != DUPLICATE_KEY)
                    .toList();

            int duplicates = e.getWriteErrors().size() - genuine.size();
            if (duplicates > 0) {
                log.debug("{} duplicate event(s) ignored in {}", duplicates, collection);
            }

            if (!genuine.isEmpty()) {
                throw new SearchStoreException(
                        "%d of %d writes to %s failed, first: %s".formatted(
                                genuine.size(), events.size(), collection, genuine.getFirst().getMessage()), e);
            }
            return e.getWriteResult().getInsertedCount();

        } catch (RuntimeException e) {
            throw new SearchStoreException("bulk write to " + collection + " failed", e);
        }
    }

    /**
     * Indexes match the queries auditors actually run. The failure index is
     * <b>partial</b> — failures and denials are a small fraction of traffic, so indexing only
     * those keeps it a fraction of the size of a full index while answering the same question.
     */
    private void ensureIndexes(String collection) {
        if (!initialisedCollections.add(collection)) {
            return;
        }
        try {
            var target = mongo.getCollection(collection);

            // "The full history of this resource" — the single most common audit query.
            target.createIndex(Indexes.compoundIndex(
                            Indexes.ascending("tenant_id", "resource_type", "resource_id"),
                            Indexes.descending("occurred_at")),
                    new IndexOptions().name("ix_resource_history").background(true));

            // "What did this person do."
            target.createIndex(Indexes.compoundIndex(
                            Indexes.ascending("tenant_id", "user_id"),
                            Indexes.descending("occurred_at")),
                    new IndexOptions().name("ix_actor_activity").background(true));

            // Time-range browsing within a tenant.
            target.createIndex(Indexes.compoundIndex(
                            Indexes.ascending("tenant_id"),
                            Indexes.descending("occurred_at")),
                    new IndexOptions().name("ix_tenant_time").background(true));

            // Everything that happened inside one drive.
            target.createIndex(Indexes.compoundIndex(
                            Indexes.ascending("tenant_id", "drive_id"),
                            Indexes.descending("occurred_at")),
                    new IndexOptions().name("ix_drive_time").background(true).sparse(true));

            target.createIndex(Indexes.compoundIndex(
                            Indexes.ascending("tenant_id", "outcome"),
                            Indexes.descending("occurred_at")),
                    new IndexOptions().name("ix_failures")
                            .partialFilterExpression(Filters.ne("outcome", "SUCCESS"))
                            .background(true));

            // Joining an audit record to application logs and traces.
            target.createIndex(Indexes.ascending("trace_id"),
                    new IndexOptions().name("ix_trace").sparse(true).background(true));

            log.info("created indexes on {}", collection);

        } catch (RuntimeException e) {
            // Never fatal: an un-indexed collection still stores events correctly, it is merely
            // slow to query. Losing writes over a missing index would be a far worse trade.
            initialisedCollections.remove(collection);
            log.warn("could not create indexes on {}: {}", collection, e.getMessage());
        }
    }

    String collectionFor(AuditEvent event) {
        Instant when = event.occurredAt() != null ? event.occurredAt() : Instant.now();
        return config.collectionPrefix() + "_" + MONTH.format(when);
    }

    private Document toDocument(AuditEvent event) {
        Document document = new Document();

        // event_id as _id is what makes redelivery idempotent: the second insert is rejected as a
        // duplicate key, which the caller treats as success.
        document.put("_id", event.eventId());
        document.put("schema_version", event.schemaVersion());

        document.put("occurred_at", toDate(event.occurredAt()));
        document.put("ingested_at", toDate(event.ingestedAt()));

        document.put("tenant_id", event.tenantId());
        putIfPresent(document, "drive_id", event.driveId());
        document.put("service_name", event.serviceName());
        putIfPresent(document, "service_version", event.serviceVersion());

        document.put("actor_type", event.actorType() == null ? null : event.actorType().name());
        document.put("user_id", event.userId());
        putIfPresent(document, "user_name", event.userName());
        putIfPresent(document, "user_role", event.userRole());
        putIfPresent(document, "ip_address", event.ipAddress());
        putIfPresent(document, "user_agent", event.userAgent());
        putIfPresent(document, "session_id", event.sessionId());

        document.put("action", event.action());
        document.put("resource_type", event.resourceType());
        document.put("resource_id", event.resourceId());
        putIfPresent(document, "resource_name", event.resourceName());
        putIfPresent(document, "before", toJson(event.before()));
        putIfPresent(document, "after", toJson(event.after()));

        document.put("outcome", event.outcome() == null ? null : event.outcome().name());
        putIfPresent(document, "failure_reason", event.failureReason());

        document.put("pii_accessed", event.piiAccessed());
        document.put("sensitive_data_accessed", event.sensitiveDataAccessed());
        putIfPresent(document, "data_classification", event.dataClassification());

        putIfPresent(document, "trace_id", event.traceId());
        putIfPresent(document, "request_id", event.requestId());

        if (event.metadata() != null && !event.metadata().isEmpty()) {
            // Metadata keys come from callers, so sanitise the characters Mongo reserves.
            Document metadata = new Document();
            event.metadata().forEach((key, value) -> metadata.put(sanitiseKey(key), value));
            document.put("metadata", metadata);
        }

        return document;
    }

    private String toJson(Map<String, Object> payload) {
        if (payload == null || payload.isEmpty()) {
            return null;
        }
        try {
            return mapper.writeValueAsString(payload);
        } catch (JacksonException e) {
            log.warn("could not serialise payload for indexing: {}", e.getMessage());
            return "{\"_error\":\"payload could not be serialised\"}";
        }
    }

    private static String sanitiseKey(String key) {
        if (key == null || key.isEmpty()) {
            return "_empty";
        }
        String cleaned = key.replace('.', '_');
        return cleaned.charAt(0) == '$' ? "_" + cleaned.substring(1) : cleaned;
    }

    private static void putIfPresent(Document document, String field, Object value) {
        if (value != null) {
            document.put(field, value);
        }
    }

    private static Date toDate(Instant instant) {
        return instant == null ? null : Date.from(instant);
    }

    @Override
    public String describe() {
        return "mongodb[" + config.collectionPrefix() + "_YYYY_MM]";
    }
}
