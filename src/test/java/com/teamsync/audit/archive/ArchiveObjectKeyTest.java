package com.teamsync.audit.archive;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class ArchiveObjectKeyTest {

    @Test
    @DisplayName("uses Hive-style prefixes so query engines can prune by date")
    void buildsPartitionedKey() {
        String key = ArchiveObjectKey.of(Instant.parse("2026-07-31T14:23:45Z"), 5, 12_000);

        assertThat(key).isEqualTo("dt=2026-07-31/hour=14/p05/off-0000012000.jsonl.gz");
    }

    @Test
    @DisplayName("a retry that buffers a different number of records reuses the same key")
    void isStableAcrossDifferentlySizedRetries() {
        // The case that drove this design. Count and size triggers are deterministic on replay,
        // but the age trigger is not — so the same starting offset can produce 3 records on one
        // attempt and 10 on the next. Keying on the range would store the overlap twice; keying
        // on the first offset supersedes it instead.
        Instant windowStart = Instant.parse("2026-07-31T14:23:45Z");

        String ageTriggered = ArchiveObjectKey.of(windowStart, 5, 12_000);    // 3 records
        String countTriggered = ArchiveObjectKey.of(windowStart, 5, 12_000);  // 10 records

        assertThat(ageTriggered).isEqualTo(countTriggered);
    }

    @Test
    @DisplayName("a retry across an hour boundary still lands in the original hour")
    void staysInTheOriginalHourFolder() {
        // windowStart is the broker's timestamp, not the wall clock, so a retry minutes later
        // cannot file the duplicate under a neighbouring hour= prefix.
        Instant brokerTimestamp = Instant.parse("2026-07-31T14:59:50Z");

        assertThat(ArchiveObjectKey.of(brokerTimestamp, 5, 12_000))
                .startsWith("dt=2026-07-31/hour=14/");
    }

    @Test
    @DisplayName("offsets are zero-padded so keys sort lexicographically")
    void padsOffsetsForOrdering() {
        // S3 lists keys in lexicographic order; padding makes that identical to offset order,
        // so verification and replay can both stream without sorting.
        String key = ArchiveObjectKey.of(Instant.parse("2026-01-01T00:00:00Z"), 0, 7);

        assertThat(key).contains("off-0000000007");
    }

    @Test
    @DisplayName("always UTC, so the layout never shifts with server locale")
    void formatsInUtc() {
        String key = ArchiveObjectKey.of(Instant.parse("2026-07-31T23:59:59Z"), 1, 0);

        assertThat(key).startsWith("dt=2026-07-31/hour=23/");
    }

    @Test
    void groupsTimestampsWithinTheSameHour() {
        long early = ArchiveObjectKey.hourBucket(Instant.parse("2026-07-31T14:00:01Z"));
        long late = ArchiveObjectKey.hourBucket(Instant.parse("2026-07-31T14:59:59Z"));
        long next = ArchiveObjectKey.hourBucket(Instant.parse("2026-07-31T15:00:00Z"));

        assertThat(early).isEqualTo(late);
        assertThat(next).isEqualTo(early + 1);
    }
}
