package com.teamsync.audit.validation;

import com.teamsync.audit.TestEvents;
import com.teamsync.audit.TestProperties;
import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.domain.Outcome;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class AuditEventValidatorTest {

    private static final Instant NOW = Instant.parse("2026-07-31T12:00:00Z");

    private final AuditEventValidator validator = new AuditEventValidator(
            TestProperties.defaults(), Clock.fixed(NOW, ZoneOffset.UTC));

    @Nested
    @DisplayName("fatal defects go to the dead-letter topic")
    class Violations {

        @Test
        void rejectsMissingEventId() {
            var result = validator.validate(TestEvents.with(b -> b.eventId(null)));

            assertThat(result.isValid()).isFalse();
            assertThat(result.describeViolations()).contains("event_id is required");
        }

        @Test
        void rejectsNonUuidEventId() {
            // Not cosmetic: event_id is the deduplication key, so two spellings of the same id
            // would let one event be stored twice.
            var result = validator.validate(TestEvents.with(b -> b.eventId("not-a-uuid")));

            assertThat(result.isValid()).isFalse();
            assertThat(result.describeViolations()).contains("RFC 4122");
        }

        @Test
        void rejectsBareVerbAction() {
            var result = validator.validate(TestEvents.with(b -> b.action("DELETE")));

            assertThat(result.isValid()).isFalse();
            assertThat(result.describeViolations()).contains("RESOURCE_VERB");
        }

        @Test
        void acceptsResourceVerbAction() {
            var result = validator.validate(TestEvents.with(b -> b.action("PERMISSION_CHANGED")));

            assertThat(result.isValid()).isTrue();
        }

        @Test
        void rejectsEventFromTheFuture() {
            var result = validator.validate(
                    TestEvents.with(b -> b.occurredAt(NOW.plus(Duration.ofHours(3)))));

            assertThat(result.isValid()).isFalse();
            assertThat(result.describeViolations()).contains("future");
        }

        @Test
        void rejectsEventOlderThanTheReplayWindow() {
            var result = validator.validate(
                    TestEvents.with(b -> b.occurredAt(NOW.minus(Duration.ofDays(45)))));

            assertThat(result.isValid()).isFalse();
            assertThat(result.describeViolations()).contains("older than");
        }

        @Test
        void rejectsOversizedPayloadRatherThanTruncatingIt() {
            // Truncating would corrupt the before/after diff, which is often the only reason the
            // record is useful. An explicit dead letter beats a quiet lie.
            Map<String, Object> huge = Map.of("blob", "x".repeat(70_000));

            var result = validator.validate(TestEvents.with(b -> b.before(huge)));

            assertThat(result.isValid()).isFalse();
            assertThat(result.describeViolations()).contains("payload");
        }
    }

    @Nested
    @DisplayName("recoverable defects are repaired, never dropped")
    class Repairs {

        @Test
        void dropsMalformedIpButKeepsTheEvent() {
            // Losing an audit record over an unparseable IP would trade a small defect for a
            // missing entry — the worse outcome.
            var result = validator.validate(TestEvents.with(b -> b.ipAddress("999.1.2.3")));

            assertThat(result.isValid()).isTrue();
            assertThat(result.event().ipAddress()).isNull();
            assertThat(result.repairs()).anyMatch(r -> r.contains("ip_address dropped"));
        }

        @Test
        void keepsValidIpv4() {
            var result = validator.validate(TestEvents.with(b -> b.ipAddress("192.168.1.254")));

            assertThat(result.event().ipAddress()).isEqualTo("192.168.1.254");
            assertThat(result.repairs()).isEmpty();
        }

        @Test
        void keepsValidIpv6() {
            var result = validator.validate(TestEvents.with(b -> b.ipAddress("2001:db8::ff00:42")));

            assertThat(result.event().ipAddress()).isEqualTo("2001:db8::ff00:42");
        }

        @Test
        void truncatesOverlongStrings() {
            var result = validator.validate(TestEvents.with(b -> b.userAgent("u".repeat(1_000))));

            assertThat(result.isValid()).isTrue();
            assertThat(result.event().userAgent()).hasSize(256);
            assertThat(result.repairs()).anyMatch(r -> r.contains("user_agent truncated"));
        }

        @Test
        void trimsExcessMetadataEntries() {
            Map<String, String> metadata = new HashMap<>();
            for (int i = 0; i < 100; i++) {
                metadata.put("key" + i, "value" + i);
            }

            var result = validator.validate(TestEvents.with(b -> b.metadata(metadata)));

            assertThat(result.isValid()).isTrue();
            assertThat(result.event().metadata()).hasSize(64);
        }

        @Test
        void fillsInMissingFailureReason() {
            // A failure with no stated reason is a recurring gap for whoever investigates later.
            var result = validator.validate(TestEvents.with(b -> b.outcome(Outcome.DENIED)));

            assertThat(result.event().failureReason()).isEqualTo("unspecified");
            assertThat(result.repairs()).anyMatch(r -> r.contains("failure_reason defaulted"));
        }

        @Test
        void leavesACleanEventUntouched() {
            var event = TestEvents.valid();

            var result = validator.validate(event);

            assertThat(result.isValid()).isTrue();
            assertThat(result.wasRepaired()).isFalse();
            assertThat(result.event()).isSameAs(event);
        }
    }

    @Nested
    @DisplayName("LENIENT mode lets a new producer's data through while it is being wired up")
    class Lenient {

        private final AuditEventValidator lenient = new AuditEventValidator(
                TestProperties.withValidationMode(AuditProperties.Validation.Mode.LENIENT),
                Clock.fixed(NOW, ZoneOffset.UTC));

        @Test
        void acceptsAnEventThatStrictModeWouldReject() {
            var event = TestEvents.with(b -> b.eventId(null).action("DELETE"));

            assertThat(lenient.validate(event).isValid()).isTrue();
        }

        @Test
        @DisplayName("still reports every defect, so you can see what to fix")
        void surfacesDefectsAsRepairs() {
            var result = lenient.validate(TestEvents.with(b -> b.action("DELETE")));

            assertThat(result.repairs()).anyMatch(r -> r.contains("RESOURCE_VERB"));
        }

        @Test
        @DisplayName("fills the fields the pipeline dereferences, and only those")
        void substitutesPlaceholdersForStructuralFields() {
            // event_id keys deduplication and partitionKey() dereferences the scope fields, so
            // leaving them null would throw further downstream.
            var result = lenient.validate(TestEvents.with(b -> b.eventId(null).occurredAt(null)));

            assertThat(result.event().eventId()).isNotBlank();
            assertThat(result.event().occurredAt()).isEqualTo(NOW);
            assertThat(result.event().partitionKey()).isEqualTo("acme:file:4471");
        }

        @Test
        @DisplayName("an oversized payload is still rejected — that is a resource limit, not a data-quality rule")
        void doesNotRelaxSizeLimits() {
            Map<String, Object> huge = Map.of("blob", "x".repeat(70_000));

            assertThat(lenient.validate(TestEvents.with(b -> b.before(huge))).isValid()).isFalse();
        }
    }

}
