package com.teamsync.audit.validation;

import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.domain.ActorType;
import com.teamsync.audit.domain.AuditActions;
import com.teamsync.audit.domain.AuditEvent;
import com.teamsync.audit.domain.Outcome;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Validates and repairs an incoming event.
 *
 * <p>Two categories, and the distinction matters more than it looks:
 *
 * <ul>
 *   <li><b>Violations</b> — the record is meaningless without them ({@code eventId},
 *       {@code occurredAt}, {@code tenantId}, the action, the resource, the outcome) or it is
 *       oversized enough to threaten the pipeline. These go to the dead-letter topic.</li>
 *   <li><b>Repairs</b> — an over-long string, a malformed IP, too many metadata keys. Rejecting
 *       the whole record for these would trade a small defect for a missing audit entry, which
 *       is the worse outcome. They are fixed, counted, and the record continues.</li>
 * </ul>
 */
@Component
public class AuditEventValidator {

    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d{2}|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d{2}|[1-9]?\\d)$");

    /** Deliberately permissive: enough to reject junk, not a full RFC 4291 grammar. */
    private static final Pattern IPV6 = Pattern.compile("^[0-9a-fA-F:]{2,45}$");

    private static final Pattern IDENTIFIER = Pattern.compile("^[\\w.:@/\\-+]{1,256}$");

    private static final Logger log = LoggerFactory.getLogger(AuditEventValidator.class);

    private final AuditProperties.Limits limits;
    private final AuditProperties.Validation.Mode mode;
    private final Clock clock;

    public AuditEventValidator(AuditProperties properties, Clock clock) {
        this.limits = properties.limits();
        this.mode = properties.validation().mode();
        this.clock = clock;

        if (mode == AuditProperties.Validation.Mode.LENIENT) {
            log.warn("""
                    Validation is LENIENT: malformed events are repaired with placeholders \
                    instead of being dead-lettered. Useful while onboarding a producer, but \
                    placeholders are indistinguishable from real values once archived — set \
                    audit.validation.mode=STRICT before production traffic.""");
        }
    }

    public ValidationResult validate(AuditEvent event) {
        List<String> violations = new ArrayList<>();
        List<String> repairs = new ArrayList<>();

        if (event == null) {
            return new ValidationResult(null, List.of("event is null"), List.of());
        }

        // ── fatal: identity ──────────────────────────────────────────────────
        if (isBlank(event.eventId())) {
            violations.add("event_id is required");
        } else if (!UUID_PATTERN.matcher(event.eventId()).matches()) {
            // Not merely cosmetic: event_id is the deduplication key in the search store, so a
            // non-canonical form would let the same event be stored twice under two spellings.
            violations.add("event_id must be an RFC 4122 UUID, was: " + truncate(event.eventId(), 64));
        }

        // ── fatal: time ──────────────────────────────────────────────────────
        if (event.occurredAt() == null) {
            violations.add("occurred_at is required");
        } else {
            Instant now = clock.instant();
            if (event.occurredAt().isAfter(now.plus(limits.maxClockSkewFuture()))) {
                violations.add("occurred_at is %s in the future (max skew %s)"
                        .formatted(event.occurredAt(), limits.maxClockSkewFuture()));
            } else if (event.occurredAt().isBefore(now.minus(limits.maxEventAge()))) {
                violations.add("occurred_at is older than %s: %s"
                        .formatted(limits.maxEventAge(), event.occurredAt()));
            }
        }

        // ── fatal: scope ─────────────────────────────────────────────────────
        requireIdentifier(event.tenantId(), "tenant_id", violations);
        requireIdentifier(event.serviceName(), "service_name", violations);

        // ── fatal: actor ─────────────────────────────────────────────────────
        if (event.actorType() == null) {
            violations.add("actor_type is required");
        }
        requireIdentifier(event.userId(), "user_id", violations);

        // ── fatal: action and resource ───────────────────────────────────────
        if (isBlank(event.action())) {
            violations.add("action is required");
        } else if (!AuditActions.isValid(event.action())) {
            violations.add("action must be RESOURCE_VERB in SCREAMING_SNAKE_CASE (e.g. FILE_DELETED), was: "
                    + truncate(event.action(), 64));
        }
        requireIdentifier(event.resourceType(), "resource_type", violations);
        requireIdentifier(event.resourceId(), "resource_id", violations);

        // ── fatal: outcome ───────────────────────────────────────────────────
        if (event.outcome() == null) {
            violations.add("outcome is required");
        }

        // ── fatal in every mode: size ────────────────────────────────────────
        // A resource limit, not a data-quality rule, so LENIENT does not relax it. Truncating
        // would corrupt the before/after diff, which is often the only reason the record is
        // useful — better an explicit dead letter than a quiet lie.
        int payloadSize = roughSize(event.before()) + roughSize(event.after());
        if (payloadSize > limits.maxPayloadBytes()) {
            violations.add("before/after payload is %d bytes, limit is %d"
                    .formatted(payloadSize, limits.maxPayloadBytes()));
            return new ValidationResult(event, violations, repairs);
        }

        if (!violations.isEmpty()) {
            if (mode == AuditProperties.Validation.Mode.STRICT) {
                return new ValidationResult(event, violations, repairs);
            }

            // LENIENT: substitute placeholders for the fields the pipeline cannot work without —
            // event_id keys deduplication, and partitionKey() dereferences the scope fields — then
            // carry the defects forward as repairs so they still show up in logs and metrics.
            log.warn("event {} would be rejected in STRICT mode: {}",
                    event.eventId(), String.join("; ", violations));
            event = fillPlaceholders(event);
            repairs.addAll(violations);
            violations = new ArrayList<>();
        }

        // ── repairs: applied only once the record is known to be salvageable ─
        AuditEvent repaired = repair(event, repairs);
        return new ValidationResult(repaired, violations, repairs);
    }

    /**
     * Minimum viable event. Only touches fields whose absence would throw further down the
     * pipeline — everything else is left exactly as the producer sent it, so the archive shows
     * what really arrived.
     */
    private AuditEvent fillPlaceholders(AuditEvent event) {
        String eventId = (event.eventId() != null && UUID_PATTERN.matcher(event.eventId()).matches())
                ? event.eventId()
                : UUID.randomUUID().toString();

        return new AuditEvent(
                eventId,
                event.schemaVersion(),
                event.occurredAt() == null ? clock.instant() : event.occurredAt(),
                event.ingestedAt(),
                blankTo(event.tenantId(), "unknown"),
                event.driveId(),
                blankTo(event.serviceName(), "unknown"),
                event.serviceVersion(),
                event.actorType() == null ? ActorType.SYSTEM : event.actorType(),
                blankTo(event.userId(), "unknown"),
                event.userName(), event.userRole(), event.ipAddress(), event.userAgent(),
                event.sessionId(),
                AuditActions.isValid(event.action()) ? event.action() : "UNKNOWN_ACTION",
                blankTo(event.resourceType(), "unknown"),
                blankTo(event.resourceId(), "unknown"),
                event.resourceName(), event.before(), event.after(),
                event.outcome(), event.failureReason(),
                event.piiAccessed(), event.sensitiveDataAccessed(), event.dataClassification(),
                event.traceId(), event.requestId(), event.metadata());
    }

    private static String blankTo(String value, String fallback) {
        return isBlank(value) ? fallback : value;
    }

    private AuditEvent repair(AuditEvent event, List<String> repairs) {
        Map<String, String> metadata = event.metadata();

        if (metadata.size() > limits.maxMetadataEntries()) {
            Map<String, String> trimmed = new LinkedHashMap<>();
            metadata.entrySet().stream()
                    .limit(limits.maxMetadataEntries())
                    .forEach(e -> trimmed.put(e.getKey(), e.getValue()));
            repairs.add("metadata truncated from %d to %d entries"
                    .formatted(metadata.size(), limits.maxMetadataEntries()));
            metadata = trimmed;
        }

        String ip = event.ipAddress();
        if (ip != null && !ip.isBlank() && !isValidIp(ip)) {
            // Keep the record, drop the field. An unparseable IP is worth knowing about but is
            // never a reason to lose the entry.
            repairs.add("ip_address dropped, not a valid address: " + truncate(ip, 64));
            ip = null;
        }

        String userAgent = boundString(event.userAgent(), "user_agent", repairs);
        String resourceName = boundString(event.resourceName(), "resource_name", repairs);
        String failureReason = boundString(event.failureReason(), "failure_reason", repairs);
        String userName = boundString(event.userName(), "user_name", repairs);
        String userRole = boundString(event.userRole(), "user_role", repairs);

        // A failure with no stated reason is a common and annoying gap for whoever investigates
        // later, so record that it was missing rather than leaving it null.
        if (event.outcome() != Outcome.SUCCESS && isBlank(failureReason)) {
            failureReason = "unspecified";
            repairs.add("failure_reason defaulted for non-success outcome");
        }

        boolean unchanged = ip == event.ipAddress()
                && userAgent == event.userAgent()
                && resourceName == event.resourceName()
                && failureReason == event.failureReason()
                && userName == event.userName()
                && userRole == event.userRole()
                && metadata == event.metadata();
        if (unchanged) {
            return event;
        }

        return new AuditEvent(
                event.eventId(), event.schemaVersion(), event.occurredAt(), event.ingestedAt(),
                event.tenantId(), event.driveId(), event.serviceName(), event.serviceVersion(),
                event.actorType(), event.userId(), userName, userRole, ip, userAgent,
                event.sessionId(),
                event.action(), event.resourceType(), event.resourceId(), resourceName,
                event.before(), event.after(),
                event.outcome(), failureReason,
                event.piiAccessed(), event.sensitiveDataAccessed(), event.dataClassification(),
                event.traceId(), event.requestId(), metadata);
    }

    private void requireIdentifier(String value, String field, List<String> violations) {
        if (isBlank(value)) {
            violations.add(field + " is required");
        } else if (!IDENTIFIER.matcher(value).matches()) {
            violations.add("%s contains illegal characters or exceeds 256 chars: %s"
                    .formatted(field, truncate(value, 64)));
        }
    }

    private String boundString(String value, String field, List<String> repairs) {
        if (value == null || value.length() <= limits.maxStringLength()) {
            return value;
        }
        repairs.add("%s truncated from %d to %d chars"
                .formatted(field, value.length(), limits.maxStringLength()));
        return value.substring(0, limits.maxStringLength());
    }

    private boolean isValidIp(String value) {
        return value.indexOf(':') >= 0 ? IPV6.matcher(value).matches() : IPV4.matcher(value).matches();
    }

    /**
     * Cheap character-count estimate rather than a full serialisation round-trip: this runs on
     * every event and only needs to be accurate enough to catch a runaway payload.
     */
    private static int roughSize(Map<String, Object> map) {
        if (map == null || map.isEmpty()) {
            return 0;
        }
        int total = 0;
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            total += entry.getKey().length() + 4;
            total += entry.getValue() == null ? 4 : String.valueOf(entry.getValue()).length();
        }
        return total;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static String truncate(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max) + "…";
    }
}
