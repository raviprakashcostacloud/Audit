package com.teamsync.audit;

import com.teamsync.audit.domain.ActorType;
import com.teamsync.audit.domain.AuditEvent;
import com.teamsync.audit.domain.Outcome;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/** Builders for valid events, so each test only states the field it cares about. */
public final class TestEvents {

    private TestEvents() {
    }

    public static AuditEvent valid() {
        return new AuditEvent(
                UUID.randomUUID().toString(),
                AuditEvent.CURRENT_SCHEMA_VERSION,
                Instant.now(),
                Instant.now(),
                "acme",
                "drive-1",
                "file-service",
                "1.4.2",
                ActorType.USER,
                "user-882",
                "Alex Chen",
                "EDITOR",
                "10.1.2.3",
                "Mozilla/5.0",
                "sess-abc",
                "FILE_DELETED",
                "file",
                "4471",
                "quarterly-report.pdf",
                Map.of(),
                Map.of(),
                Outcome.SUCCESS,
                null,
                false,
                false,
                "INTERNAL",
                "trace-xyz",
                "req-123",
                Map.of());
    }

    public static AuditEvent with(java.util.function.UnaryOperator<Builder> customiser) {
        return customiser.apply(new Builder(valid())).build();
    }

    /** Minimal mutable view used only by tests. */
    public static final class Builder {
        private AuditEvent event;

        Builder(AuditEvent event) {
            this.event = event;
        }

        public Builder eventId(String value) {
            event = copy(value, event.occurredAt(), event.action(), event.outcome(),
                    event.before(), event.after(), event.ipAddress(), event.metadata(),
                    event.failureReason(), event.userAgent());
            return this;
        }

        public Builder occurredAt(Instant value) {
            event = copy(event.eventId(), value, event.action(), event.outcome(),
                    event.before(), event.after(), event.ipAddress(), event.metadata(),
                    event.failureReason(), event.userAgent());
            return this;
        }

        public Builder action(String value) {
            event = copy(event.eventId(), event.occurredAt(), value, event.outcome(),
                    event.before(), event.after(), event.ipAddress(), event.metadata(),
                    event.failureReason(), event.userAgent());
            return this;
        }

        public Builder outcome(Outcome value) {
            event = copy(event.eventId(), event.occurredAt(), event.action(), value,
                    event.before(), event.after(), event.ipAddress(), event.metadata(),
                    event.failureReason(), event.userAgent());
            return this;
        }

        public Builder before(Map<String, Object> value) {
            event = copy(event.eventId(), event.occurredAt(), event.action(), event.outcome(),
                    value, event.after(), event.ipAddress(), event.metadata(),
                    event.failureReason(), event.userAgent());
            return this;
        }

        public Builder after(Map<String, Object> value) {
            event = copy(event.eventId(), event.occurredAt(), event.action(), event.outcome(),
                    event.before(), value, event.ipAddress(), event.metadata(),
                    event.failureReason(), event.userAgent());
            return this;
        }

        public Builder ipAddress(String value) {
            event = copy(event.eventId(), event.occurredAt(), event.action(), event.outcome(),
                    event.before(), event.after(), value, event.metadata(),
                    event.failureReason(), event.userAgent());
            return this;
        }

        public Builder metadata(Map<String, String> value) {
            event = copy(event.eventId(), event.occurredAt(), event.action(), event.outcome(),
                    event.before(), event.after(), event.ipAddress(), value,
                    event.failureReason(), event.userAgent());
            return this;
        }

        public Builder userAgent(String value) {
            event = copy(event.eventId(), event.occurredAt(), event.action(), event.outcome(),
                    event.before(), event.after(), event.ipAddress(), event.metadata(),
                    event.failureReason(), value);
            return this;
        }

        public AuditEvent build() {
            return event;
        }

        private AuditEvent copy(String eventId, Instant occurredAt, String action, Outcome outcome,
                                Map<String, Object> before, Map<String, Object> after,
                                String ip, Map<String, String> metadata, String failureReason,
                                String userAgent) {
            return new AuditEvent(eventId, event.schemaVersion(), occurredAt, event.ingestedAt(),
                    event.tenantId(), event.driveId(), event.serviceName(), event.serviceVersion(),
                    event.actorType(), event.userId(), event.userName(), event.userRole(),
                    ip, userAgent, event.sessionId(),
                    action, event.resourceType(), event.resourceId(), event.resourceName(),
                    before, after, outcome, failureReason,
                    event.piiAccessed(), event.sensitiveDataAccessed(), event.dataClassification(),
                    event.traceId(), event.requestId(), metadata);
        }
    }
}
