package com.teamsync.audit.archive;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Builds the object key for one archived batch.
 *
 * <pre>
 * dt=2026-07-31/hour=14/p05/off-0000012000.jsonl.gz
 * </pre>
 *
 * <p>Two properties the rest of the design depends on:
 *
 * <ul>
 *   <li><b>Hive-style {@code dt=} / {@code hour=} prefixes.</b> Trino prunes on these, so a
 *       one-day query lists one day of objects instead of seven years of them. Without the
 *       prefixes every cold query would degrade into a full-bucket scan.</li>
 *   <li><b>The key is the partition and the <i>first</i> offset — never wall-clock time, a random
 *       id, or the offset range.</b> This is what makes at-least-once delivery safe without
 *       transactions.</li>
 * </ul>
 *
 * <h2>Why the first offset alone, and not the range</h2>
 * A batch is flushed by whichever trigger fires first. Count and size are deterministic — the
 * same records produce the same boundary on a replay — but the <b>age</b> trigger is not, because
 * it depends on wall clock and arrival rate. So the same starting offset can yield a
 * different-sized batch on a second attempt:
 *
 * <pre>
 * attempt 1: age trigger fires with 3 records   → offsets 2..4
 * crash before the offset commit
 * attempt 2: count trigger fires with 10 records → offsets 2..11
 * </pre>
 *
 * Keying on the range would write {@code off-2-4} and {@code off-2-11} as two distinct objects,
 * leaving records 2, 3 and 4 stored twice — invisible to the search store, which deduplicates on
 * {@code event_id}, but double-counted by every query over the archive.
 *
 * <p>Keyed on the first offset the retry writes {@code off-2} again, superseding the shorter
 * attempt instead of duplicating it. It is equally safe in the other direction: a retry that
 * produces <i>fewer</i> records leaves the remainder to start a new object at its own first
 * offset, so there is neither overlap nor gap.
 *
 * <p>This works because of an invariant established elsewhere: the commit watermark is the open
 * buffer's first offset (see {@code ArchiveBufferManager#committableOffsets}), so a redelivery
 * always resumes exactly at a buffer boundary — and therefore at a key already in use.
 *
 * <p>The last offset moves into object metadata ({@code x-amz-meta-last-offset}), where gap
 * detection still reaches it. Verification reads object metadata anyway, for the checksum.
 */
public final class ArchiveObjectKey {

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd")
            .withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter HOUR = DateTimeFormatter.ofPattern("HH")
            .withZone(ZoneOffset.UTC);

    private ArchiveObjectKey() {
    }

    /**
     * @param windowStart {@code ingestedAt} of the first record — the broker's timestamp, not the
     *                    wall clock. That matters: a retry minutes later, possibly across an hour
     *                    boundary, must still resolve to the same {@code hour=} prefix, or the
     *                    duplicate would simply reappear in a neighbouring folder. Always UTC, so
     *                    the layout never shifts with server locale.
     * @param firstOffset offset of the first record; the last offset travels in object metadata
     */
    public static String of(Instant windowStart, int partition, long firstOffset) {
        return "dt=%s/hour=%s/p%02d/off-%010d.jsonl.gz".formatted(
                DATE.format(windowStart),
                HOUR.format(windowStart),
                partition,
                firstOffset);
    }

    /**
     * The UTC hour a record belongs to. A buffer is flushed when this changes so that no object
     * ever straddles an hour boundary — otherwise a query pruned to {@code hour=15} would
     * silently miss records sitting in the {@code hour=14} file.
     */
    public static long hourBucket(Instant timestamp) {
        return timestamp.getEpochSecond() / 3600;
    }

    /** Prefix covering every object written for one UTC hour, across all partitions. */
    public static String hourPrefix(LocalDate date, int hour) {
        return "dt=%s/hour=%02d/".formatted(date, hour);
    }

    /** Prefix covering one whole UTC day. */
    public static String dayPrefix(LocalDate date) {
        return "dt=%s/".formatted(date);
    }

    /**
     * Reverses {@link #of}. The sealer needs the partition and first offset of every object to
     * check that offset ranges are contiguous, and reading them back out of the key avoids a
     * metadata round trip per object just to learn where it belongs.
     *
     * @return the parsed components, or empty if the key is not a data object — manifests and
     *         anything else under the bucket are skipped rather than treated as corruption
     */
    public static Optional<Parsed> parse(String key) {
        Matcher matcher = KEY_PATTERN.matcher(key);
        if (!matcher.matches()) {
            return Optional.empty();
        }
        return Optional.of(new Parsed(
                LocalDate.parse(matcher.group(1)),
                Integer.parseInt(matcher.group(2)),
                Integer.parseInt(matcher.group(3)),
                Long.parseLong(matcher.group(4))));
    }

    /**
     * Accepts the current {@code off-<first>} form and the earlier {@code off-<first>-<last>} one.
     *
     * <p>Objects written before the rename cannot be removed — Object Lock holds them for the full
     * retention period — so a sealer that only understood the new form would skip them silently
     * and report their offsets as missing. In a tool whose whole job is detecting absence, quietly
     * ignoring an object it does not recognise is the worst possible default.
     */
    private static final Pattern KEY_PATTERN = Pattern.compile(
            "^dt=(\\d{4}-\\d{2}-\\d{2})/hour=(\\d{2})/p(\\d{2,})/off-(\\d{10,})(?:-\\d{10,})?\\.jsonl\\.gz$");

    /** Components encoded in an object key. */
    public record Parsed(LocalDate date, int hour, int partition, long firstOffset) {
    }
}
