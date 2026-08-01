package com.teamsync.audit.config;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.List;

/**
 * All tunables for the service, validated at startup so a bad value fails the boot rather than
 * surfacing as corrupt data hours later.
 */
@Validated
@ConfigurationProperties(prefix = "audit")
public record AuditProperties(

        @NotNull Topics topics,
        @NotNull Archive archive,
        @NotNull Search search,
        @NotNull Limits limits,
        @NotNull Masking masking,
        @NotNull Validation validation

) {

    /** How strictly incoming events are policed. */
    public record Validation(@NotNull @DefaultValue("STRICT") Mode mode) {

        public enum Mode {
            /**
             * Production setting. Structurally broken events go to the dead-letter topic rather
             * than polluting a seven-year archive that cannot be edited afterwards.
             */
            STRICT,

            /**
             * Onboarding setting. Every defect is logged and repaired with a placeholder instead
             * of rejecting the event, so a new producer can see exactly which fields it is
             * getting wrong while data still flows end to end.
             *
             * <p>Not for production: placeholders like {@code unknown} are indistinguishable from
             * real values once they are in the archive.
             */
            LENIENT
        }
    }

    /** Kafka topic names. */
    public record Topics(
            @NotBlank @DefaultValue("audit.events.v1") String events,
            @NotBlank @DefaultValue("audit.retry.search.v1") String searchRetry,
            @NotBlank @DefaultValue("audit.dlq.v1") String deadLetter
    ) {
    }

    /**
     * Object-storage archive settings.
     *
     * <p>The three flush triggers exist together on purpose. Count alone produces useless
     * kilobyte files at low volume, because a poll batch splits across every partition the pod
     * owns; time alone produces oversized files under load. Whichever fires first wins.
     */
    public record Archive(
            @NotBlank String endpoint,
            @NotBlank String bucket,
            @NotBlank String accessKey,
            @NotBlank String secretKey,
            @NotBlank @DefaultValue("us-east-1") String region,
            @DefaultValue("true") boolean pathStyleAccess,

            /** Object Lock retention applied to every archived object. */
            @DefaultValue("7") @Positive int retentionDays,

            /**
             * COMPLIANCE cannot be bypassed by anyone, including root — which is the entire
             * point. GOVERNANCE can be overridden by a privileged user and is only ever
             * appropriate for a throwaway environment.
             */
            @NotBlank @DefaultValue("COMPLIANCE") String retentionMode,

            /** Create the bucket (with Object Lock) at startup if it is missing. */
            @DefaultValue("true") boolean createBucketIfMissing,

            @DefaultValue("10000") @Positive int flushRecordCount,
            @DefaultValue("16777216") @Positive long flushBytes,
            @DefaultValue("5m") Duration flushInterval,

            /** Guard rail: total buffered bytes across all partitions in this pod. */
            @DefaultValue("134217728") @Positive long maxTotalBufferBytes
    ) {
    }

    /** Search-store settings. Monthly collections are dropped whole rather than TTL-expired. */
    public record Search(
            @NotBlank @DefaultValue("audit_events") String collectionPrefix,
            @DefaultValue("90") @Positive int retentionDays,
            @DefaultValue("true") boolean enabled
    ) {
    }

    /** Hard bounds. Anything past these is rejected to the dead-letter topic. */
    public record Limits(
            @DefaultValue("65536") @Positive int maxPayloadBytes,
            @DefaultValue("1048576") @Positive int maxEventBytes,
            @DefaultValue("256") @Positive int maxStringLength,
            @DefaultValue("64") @Positive int maxMetadataEntries,

            /** Reject events dated further ahead than this; a wildly skewed clock is a bug. */
            @DefaultValue("1h") Duration maxClockSkewFuture,

            /** Reject events older than this; almost always a replay or a broken backfill. */
            @DefaultValue("30d") Duration maxEventAge
    ) {
    }

    /** PII masking. Applied centrally because a leak into locked storage is permanent. */
    public record Masking(
            @DefaultValue("true") boolean enabled,

            /** Field names (case-insensitive, substring match) whose values are replaced. */
            @DefaultValue("password,passwd,secret,token,apiKey,api_key,authorization,cookie,"
                    + "ssn,socialSecurity,creditCard,card_number,cardNumber,cvv,pin,privateKey")
            List<String> sensitiveFieldNames,

            /** Redact values that look like secrets even when the field name is innocuous. */
            @DefaultValue("true") boolean scanValues,

            @NotBlank @DefaultValue("***REDACTED***") String replacement,

            @Min(0) @DefaultValue("4") int visibleSuffixLength
    ) {
    }
}
