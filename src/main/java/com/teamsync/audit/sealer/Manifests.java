package com.teamsync.audit.sealer;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

/**
 * The documents the sealer produces.
 *
 * <p>These are the evidence. They are written under Object Lock alongside the data, because a
 * manifest an attacker can rewrite proves nothing about the objects it describes — they would
 * simply change both.
 */
public final class Manifests {

    public static final String SCHEMA_VERSION = "1";

    private Manifests() {
    }

    /** Prefix all manifests live under, so they are easy to exclude when scanning data objects. */
    public static String hourKey(LocalDate date, int hour) {
        return "dt=%s/_manifests/hour-%02d.json".formatted(date, hour);
    }

    public static String dayKey(LocalDate date) {
        return "dt=%s/_manifests/daily-root.json".formatted(date);
    }

    /**
     * One archived object as recorded in a manifest. Copying the hash out of object metadata and
     * into a separate document is the entire point of sealing: on its own, an object's metadata
     * is self-referential, and whoever could alter the content could alter the checksum with it.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ObjectEntry(
            String key,
            String sha256,
            int partition,
            long firstOffset,
            long lastOffset,
            int recordCount,
            long sizeBytes
    ) {
    }

    /**
     * Per-partition coverage for one window.
     *
     * <p>{@code contiguous} is what catches an object that never arrived. A hash proves that what
     * is present is unaltered; only the offset ranges prove that nothing is <i>absent</i>.
     */
    public record PartitionRange(
            long firstOffset,
            long lastOffset,
            int objectCount,
            int recordCount,
            boolean contiguous,
            List<String> gaps
    ) {
    }

    /** Seal for a single UTC hour. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record HourManifest(
            String schemaVersion,
            String window,
            Instant sealedAt,

            /**
             * True when this hour was sealed well after it closed. A late seal is still evidence,
             * but a weaker kind — an object could have been injected into the window before it was
             * sealed — so an auditor is told rather than left to infer it.
             */
            boolean sealedLate,
            long delayMinutes,

            int objectCount,
            int recordCount,
            Map<String, PartitionRange> partitions,
            List<ObjectEntry> objects,
            String merkleRoot
    ) {
    }

    /**
     * Seal for a whole UTC day.
     *
     * <p>{@code previousRoot} is what makes the days a chain: remove one day's manifest and the
     * next day's root references something that no longer exists. Without it, an entire day could
     * be deleted and every remaining seal would still verify.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DailyRoot(
            String schemaVersion,
            LocalDate date,
            Instant sealedAt,
            boolean sealedLate,

            LocalDate previousDate,
            String previousRoot,

            List<HourEntry> hours,
            int objectCount,
            int recordCount,
            String root
    ) {
    }

    public record HourEntry(int hour, String merkleRoot, int objectCount, int recordCount) {
    }
}
