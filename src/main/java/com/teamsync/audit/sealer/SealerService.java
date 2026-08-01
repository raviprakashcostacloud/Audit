package com.teamsync.audit.sealer;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Produces the seals.
 *
 * <p>Sealing is a pure function of what is in the archive, which is the property that makes a
 * missed run survivable: running three days late produces byte-for-byte the same manifests as
 * running on time. A per-event hash chain would not have this — a missing link there is
 * unrecoverable, because the chain is built during ingest and cannot be reconstructed afterwards.
 *
 * <p>What a late run <i>does</i> cost is the window in which an object could have been added.
 * Object Lock prevents anything already written from being changed or removed, but it does not
 * stop a new object appearing under a past date. Sealing closes that window, so lateness is
 * recorded in the manifest rather than hidden.
 */
@Service
public class SealerService {

    private static final Logger log = LoggerFactory.getLogger(SealerService.class);

    private final ArchiveInventory inventory;
    private final ManifestStore manifests;
    private final SealerProperties config;
    private final Clock clock;

    public SealerService(ArchiveInventory inventory,
                         ManifestStore manifests,
                         SealerProperties config,
                         Clock clock) {
        this.inventory = inventory;
        this.manifests = manifests;
        this.config = config;
        this.clock = clock;
    }

    /**
     * Seals everything outstanding, oldest first.
     *
     * <p>Order is not cosmetic. Each daily root embeds the previous day's, so sealing 31 before 30
     * would leave a permanent hole in the chain — the reference would point at a root that does
     * not exist and can never be created, because the day it belongs to is already sealed.
     */
    public SealResult catchUp() {
        LocalDate today = LocalDate.now(clock.withZone(ZoneOffset.UTC));
        LocalDate yesterday = today.minusDays(1);

        LocalDate from = findFirstUnsealedDate(yesterday);
        if (from == null) {
            log.info("nothing to seal; everything up to {} is already sealed", yesterday);
            return sealTodaysClosedHours(today, new SealResult());
        }

        log.info("sealing {} .. {}", from, yesterday);
        SealResult result = new SealResult();

        for (LocalDate date = from; !date.isAfter(yesterday); date = date.plusDays(1)) {
            sealDay(date, result);
        }

        // Today's completed hours get an hourly seal now; the daily root waits until the day is
        // over, so the window an injected object could slip into is an hour, not a day.
        return sealTodaysClosedHours(today, result);
    }

    /** Seals one named day, whatever its state. Used by {@code --audit.sealer.window}. */
    public SealResult sealWindow(LocalDate date) {
        SealResult result = new SealResult();
        sealDay(date, result);
        return result;
    }

    private SealResult sealTodaysClosedHours(LocalDate today, SealResult result) {
        int currentHour = Instant.now(clock).atZone(ZoneOffset.UTC).getHour();
        for (int hour = 0; hour < currentHour; hour++) {
            sealHourIfNeeded(today, hour, result);
        }
        return result;
    }

    private void sealDay(LocalDate date, SealResult result) {
        for (int hour : inventory.hoursWithData(date)) {
            sealHourIfNeeded(date, hour, result);
        }
        sealDailyRootIfNeeded(date, result);
    }

    private void sealHourIfNeeded(LocalDate date, int hour, SealResult result) {
        if (manifests.readHour(date, hour).isPresent()) {
            result.hoursSkipped++;
            return;
        }

        List<ArchiveInventory.ArchivedObject> objects = inventory.listHour(date, hour);
        if (objects.isEmpty()) {
            return;
        }

        Instant windowClosed = date.atStartOfDay(ZoneOffset.UTC).plusHours(hour + 1L).toInstant();
        Instant now = Instant.now(clock);
        Duration delay = Duration.between(windowClosed, now);
        boolean late = delay.compareTo(config.lateAfter()) > 0;

        Map<String, Manifests.PartitionRange> partitions = coverage(objects);
        List<Manifests.ObjectEntry> entries = new ArrayList<>(objects.size());
        List<MerkleTree.Leaf> leaves = new ArrayList<>(objects.size());
        int records = 0;

        for (ArchiveInventory.ArchivedObject object : objects) {
            entries.add(new Manifests.ObjectEntry(object.key(), object.sha256(), object.partition(),
                    object.firstOffset(), object.lastOffset(), object.recordCount(),
                    object.sizeBytes()));
            leaves.add(new MerkleTree.Leaf(object.key(), object.sha256()));
            records += object.recordCount();
        }

        var manifest = new Manifests.HourManifest(
                Manifests.SCHEMA_VERSION,
                "%sT%02d".formatted(date, hour),
                now,
                late,
                Math.max(0, delay.toMinutes()),
                objects.size(),
                records,
                partitions,
                entries,
                MerkleTree.root(leaves));

        manifests.writeHour(date, hour, manifest);

        result.hoursSealed++;
        result.objectsSealed += objects.size();
        result.recordsSealed += records;
        partitions.forEach((partition, range) -> {
            if (!range.contiguous()) {
                result.gaps.add("%s hour=%02d p%s: %s".formatted(
                        date, hour, partition, String.join(", ", range.gaps())));
            }
        });

        if (late) {
            result.lateSeals++;
            log.warn("hour {} sealed {} minutes after it closed — an object could have been added "
                    + "to this window before it was sealed", manifest.window(), delay.toMinutes());
        }
    }

    private void sealDailyRootIfNeeded(LocalDate date, SealResult result) {
        if (manifests.readDay(date).isPresent()) {
            return;
        }

        List<Manifests.HourEntry> hours = new ArrayList<>();
        List<String> roots = new ArrayList<>();
        int objects = 0;
        int records = 0;

        for (int hour = 0; hour < 24; hour++) {
            Optional<Manifests.HourManifest> manifest = manifests.readHour(date, hour);
            if (manifest.isEmpty()) {
                continue;
            }
            Manifests.HourManifest hourly = manifest.get();
            hours.add(new Manifests.HourEntry(hour, hourly.merkleRoot(),
                    hourly.objectCount(), hourly.recordCount()));
            roots.add(hourly.merkleRoot());
            objects += hourly.objectCount();
            records += hourly.recordCount();
        }

        if (hours.isEmpty()) {
            return;
        }

        LocalDate previousDate = date.minusDays(1);
        String previousRoot = manifests.readDay(previousDate)
                .map(Manifests.DailyRoot::root)
                .orElse(null);

        if (previousRoot == null) {
            // Either the first day ever sealed, or the chain genuinely starts here. Recorded as
            // such rather than fabricating a link, so a verifier can tell the two apart.
            log.info("no root for {}; {} starts a new chain segment", previousDate, date);
        }

        List<String> chainInput = new ArrayList<>();
        chainInput.add(previousRoot == null ? MerkleTree.EMPTY_ROOT : previousRoot);
        chainInput.addAll(roots);

        Instant now = Instant.now(clock);
        Instant dayClosed = date.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant();
        boolean late = Duration.between(dayClosed, now).compareTo(config.lateAfter()) > 0;

        var root = new Manifests.DailyRoot(
                Manifests.SCHEMA_VERSION,
                date,
                now,
                late,
                previousRoot == null ? null : previousDate,
                previousRoot,
                hours,
                objects,
                records,
                MerkleTree.combine(chainInput));

        manifests.writeDay(date, root);
        result.daysSealed++;
        result.dailyRoots.put(date, root.root());

        log.info("daily root for {}: {} ({} objects, {} records)",
                date, root.root(), objects, records);
    }

    /**
     * Per-partition offset coverage, and whether it has holes.
     *
     * <p>A checksum only proves that what is present is unaltered. Detecting that something is
     * <i>absent</i> — a lost object, or a truncated tail — needs the offset ranges, which is why
     * they are recorded alongside the hashes.
     *
     * <p>Note that dead-lettered records legitimately produce gaps today: their offsets never
     * reach the archive. Until the ingest path writes a tombstone for them, a gap here means
     * "investigate", not "definitely lost".
     */
    private Map<String, Manifests.PartitionRange> coverage(
            List<ArchiveInventory.ArchivedObject> objects) {

        Map<Integer, List<ArchiveInventory.ArchivedObject>> byPartition = new TreeMap<>();
        for (ArchiveInventory.ArchivedObject object : objects) {
            byPartition.computeIfAbsent(object.partition(), k -> new ArrayList<>()).add(object);
        }

        Map<String, Manifests.PartitionRange> coverage = new LinkedHashMap<>();

        byPartition.forEach((partition, partitionObjects) -> {
            List<String> gaps = new ArrayList<>();
            int records = 0;
            long expectedNext = -1;

            for (ArchiveInventory.ArchivedObject object : partitionObjects) {
                if (expectedNext >= 0 && object.firstOffset() != expectedNext) {
                    gaps.add("%d..%d".formatted(expectedNext, object.firstOffset() - 1));
                }
                expectedNext = object.lastOffset() + 1;
                records += object.recordCount();
            }

            coverage.put(Integer.toString(partition), new Manifests.PartitionRange(
                    partitionObjects.getFirst().firstOffset(),
                    partitionObjects.getLast().lastOffset(),
                    partitionObjects.size(),
                    records,
                    gaps.isEmpty(),
                    gaps));
        });

        return coverage;
    }

    /**
     * The day after the most recent daily root, or {@code null} if everything is already sealed.
     * Bounded by {@code maxLookbackDays} so a first run against an unsealed bucket terminates.
     */
    private LocalDate findFirstUnsealedDate(LocalDate yesterday) {
        LocalDate earliest = yesterday.minusDays(config.maxLookbackDays());

        for (LocalDate date = yesterday; !date.isBefore(earliest); date = date.minusDays(1)) {
            if (manifests.readDay(date).isPresent()) {
                return date.equals(yesterday) ? null : date.plusDays(1);
            }
        }

        log.warn("no daily root found in the last {} days; sealing from {}",
                config.maxLookbackDays(), earliest);
        return earliest;
    }

    /** What one run did, for logging and for the process exit code. */
    public static final class SealResult {
        public int hoursSealed;
        public int hoursSkipped;
        public int daysSealed;
        public int objectsSealed;
        public int recordsSealed;
        public int lateSeals;
        public final List<String> gaps = new ArrayList<>();
        public final Map<LocalDate, String> dailyRoots = new LinkedHashMap<>();

        public boolean sealedAnything() {
            return hoursSealed > 0 || daysSealed > 0;
        }
    }
}
