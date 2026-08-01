package com.teamsync.audit;

import com.teamsync.audit.config.AuditProperties;

import java.time.Duration;
import java.util.List;

/**
 * Configuration for tests, in one place.
 *
 * <p>Each test overrides only the knob it exercises, so adding a property to
 * {@link AuditProperties} does not break every test that merely needed a valid instance.
 */
public final class TestProperties {

    private TestProperties() {
    }

    public static AuditProperties defaults() {
        return build(10_000, 16_777_216, Duration.ofMinutes(5),
                AuditProperties.Validation.Mode.STRICT);
    }

    public static AuditProperties withFlushTriggers(int records, long bytes, Duration interval) {
        return build(records, bytes, interval, AuditProperties.Validation.Mode.STRICT);
    }

    public static AuditProperties withValidationMode(AuditProperties.Validation.Mode mode) {
        return build(10_000, 16_777_216, Duration.ofMinutes(5), mode);
    }

    private static AuditProperties build(int flushRecords, long flushBytes, Duration flushInterval,
                                         AuditProperties.Validation.Mode mode) {
        return new AuditProperties(
                new AuditProperties.Topics("audit.events.v1", "audit.retry.search.v1", "audit.dlq.v1"),
                new AuditProperties.Archive("http://localhost:9000", "audit-archive", "key", "secret",
                        "us-east-1", true, 7, "COMPLIANCE", true,
                        flushRecords, flushBytes, flushInterval, 134_217_728),
                new AuditProperties.Search("audit_events", 90, true),
                new AuditProperties.Limits(65_536, 1_048_576, 256, 64,
                        Duration.ofHours(1), Duration.ofDays(30)),
                new AuditProperties.Masking(true,
                        List.of("password", "secret", "token", "apikey", "api_key", "authorization"),
                        true, "***REDACTED***", 4),
                new AuditProperties.Validation(mode));
    }
}
