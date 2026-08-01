package com.teamsync.audit.domain;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.Map;

/**
 * A single audited action. This is the canonical in-memory form; every adapter (Kafka, object
 * storage, search store) serialises from this and nothing else.
 *
 * <p>Field names are serialised as {@code snake_case} on the wire — see
 * {@code JacksonConfig#auditObjectMapper()}. Unknown properties are ignored on read so an older
 * consumer never rejects a record written by a newer producer.
 *
 * <p>Two design points that are easy to get wrong:
 * <ul>
 *   <li><b>Two timestamps.</b> {@code occurredAt} comes from the producer and is business truth;
 *       {@code ingestedAt} is stamped by this service from the broker's clock. Producer clocks
 *       drift, so ordering and debugging always use {@code ingestedAt}.</li>
 *   <li><b>Denormalised actor.</b> {@code userName} and {@code userRole} are copied in at the
 *       moment of the action rather than resolved later. Looking them up downstream would record
 *       the role the person holds <i>now</i>, silently rewriting history after a role change.</li>
 * </ul>
 *
 * <p>Instances are immutable. Use {@link #withIngestedAt(Instant)} and {@link #withMasked} to
 * derive modified copies.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AuditEvent(

        // ── identity ─────────────────────────────────────────────────────────
        String eventId,
        String schemaVersion,

        // ── when ─────────────────────────────────────────────────────────────
        Instant occurredAt,
        Instant ingestedAt,

        // ── scope ────────────────────────────────────────────────────────────
        String tenantId,
        String driveId,
        String serviceName,
        String serviceVersion,

        // ── who ──────────────────────────────────────────────────────────────
        ActorType actorType,
        String userId,
        String userName,
        String userRole,
        String ipAddress,
        String userAgent,
        String sessionId,

        // ── what ─────────────────────────────────────────────────────────────
        String action,
        String resourceType,
        String resourceId,
        String resourceName,
        Map<String, Object> before,
        Map<String, Object> after,

        // ── result ───────────────────────────────────────────────────────────
        Outcome outcome,
        String failureReason,

        // ── compliance ───────────────────────────────────────────────────────
        boolean piiAccessed,
        boolean sensitiveDataAccessed,
        String dataClassification,

        // ── correlation ──────────────────────────────────────────────────────
        String traceId,
        String requestId,

        // ── extensibility ────────────────────────────────────────────────────
        Map<String, String> metadata

) {

    /** Current schema version. Bump only on a breaking change; add fields freely without one. */
    public static final String CURRENT_SCHEMA_VERSION = "1";

    /**
     * Defensive normalisation. Collections are copied and made unmodifiable so a producer cannot
     * mutate an event after handing it over, and {@code null} maps become empty ones so every
     * downstream stage can iterate without a null check.
     */
    public AuditEvent {
        schemaVersion = schemaVersion == null ? CURRENT_SCHEMA_VERSION : schemaVersion;
        before = before == null ? Map.of() : Map.copyOf(before);
        after = after == null ? Map.of() : Map.copyOf(after);
        metadata = metadata == null ? Map.of() : Map.copyOf(metadata);
    }

    /**
     * Kafka partition key.
     *
     * <p>Keying on the resource — rather than the service or the user — spreads load evenly
     * <i>and</i> puts every event for one object in a single partition in order, which makes
     * "the full history of this file" a single ordered read. That is the query auditors actually
     * run.
     */
    @JsonIgnore
    public String partitionKey() {
        return tenantId + ":" + resourceType + ":" + resourceId;
    }

    /** Copy with the broker-side arrival time stamped in. */
    public AuditEvent withIngestedAt(Instant stamped) {
        return new AuditEvent(eventId, schemaVersion, occurredAt, stamped,
                tenantId, driveId, serviceName, serviceVersion,
                actorType, userId, userName, userRole, ipAddress, userAgent, sessionId,
                action, resourceType, resourceId, resourceName, before, after,
                outcome, failureReason,
                piiAccessed, sensitiveDataAccessed, dataClassification,
                traceId, requestId, metadata);
    }

    /** Copy with masked payloads and metadata substituted in. */
    public AuditEvent withMasked(Map<String, Object> maskedBefore,
                                 Map<String, Object> maskedAfter,
                                 Map<String, String> maskedMetadata) {
        return new AuditEvent(eventId, schemaVersion, occurredAt, ingestedAt,
                tenantId, driveId, serviceName, serviceVersion,
                actorType, userId, userName, userRole, ipAddress, userAgent, sessionId,
                action, resourceType, resourceId, resourceName, maskedBefore, maskedAfter,
                outcome, failureReason,
                piiAccessed, sensitiveDataAccessed, dataClassification,
                traceId, requestId, maskedMetadata);
    }
}
