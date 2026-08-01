package com.teamsync.audit.sealer;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Checks the archive against its seals.
 *
 * <p>Four distinct things can be wrong, and each needs a different signal to catch it:
 *
 * <table border="1">
 *   <caption>Detection</caption>
 *   <tr><th>Problem</th><th>Caught by</th></tr>
 *   <tr><td>An object's content changed</td><td>Recomputed hash vs the manifest (deep mode)</td></tr>
 *   <tr><td>An object was removed</td><td>Manifest entry with no matching object</td></tr>
 *   <tr><td>An object was added after sealing</td><td>Object present that the manifest does not list</td></tr>
 *   <tr><td>A whole day vanished</td><td>The next day's root references a root that is gone</td></tr>
 * </table>
 *
 * <p>The third row is the one people forget. Object Lock stops anything already written from being
 * changed or deleted, but nothing stops a <i>new</i> object appearing under a past date — so a
 * manifest is as much a statement about what was <b>not</b> there as about what was.
 */
@Service
public class VerificationService {

    private static final Logger log = LoggerFactory.getLogger(VerificationService.class);

    private final ArchiveInventory inventory;
    private final ManifestStore manifests;
    private final SealerProperties config;

    public VerificationService(ArchiveInventory inventory,
                               ManifestStore manifests,
                               SealerProperties config) {
        this.inventory = inventory;
        this.manifests = manifests;
        this.config = config;
    }

    public Report verifyDay(LocalDate date) {
        Report report = new Report(date);

        Optional<Manifests.DailyRoot> daily = manifests.readDay(date);
        if (daily.isEmpty()) {
            report.problems.add("no daily root for " + date + " — this day was never sealed");
            return report;
        }

        Manifests.DailyRoot root = daily.get();
        report.dailyRoot = root.root();
        report.sealedLate = root.sealedLate();

        verifyChain(root, report);

        List<String> hourlyRoots = new ArrayList<>();
        for (Manifests.HourEntry hour : root.hours()) {
            String recomputed = verifyHour(date, hour.hour(), report);
            hourlyRoots.add(recomputed == null ? hour.merkleRoot() : recomputed);

            if (recomputed != null && !recomputed.equals(hour.merkleRoot())) {
                report.problems.add("hour %02d: Merkle root does not match the manifest"
                        .formatted(hour.hour()));
            }
        }

        List<String> chainInput = new ArrayList<>();
        chainInput.add(root.previousRoot() == null ? MerkleTree.EMPTY_ROOT : root.previousRoot());
        chainInput.addAll(hourlyRoots);

        String recomputedDaily = MerkleTree.combine(chainInput);
        if (!recomputedDaily.equals(root.root())) {
            report.problems.add(
                    "daily root does not match: manifest says %s, recomputed %s"
                            .formatted(root.root(), recomputedDaily));
        }

        return report;
    }

    /**
     * Confirms the previous day's root still exists and still has the recorded value.
     *
     * <p>Without this an entire day could be removed and every surviving seal would verify
     * happily — the chain is the only thing that makes a missing day visible.
     */
    private void verifyChain(Manifests.DailyRoot root, Report report) {
        if (root.previousRoot() == null) {
            report.notes.add("chain starts here — no previous root recorded");
            return;
        }

        Optional<Manifests.DailyRoot> previous = manifests.readDay(root.previousDate());
        if (previous.isEmpty()) {
            report.problems.add(
                    "chain broken: %s references the root of %s, which no longer exists"
                            .formatted(root.date(), root.previousDate()));
            return;
        }

        if (!previous.get().root().equals(root.previousRoot())) {
            report.problems.add(
                    "chain broken: %s recorded %s as the root of %s, but it is now %s"
                            .formatted(root.date(), root.previousRoot(), root.previousDate(),
                                    previous.get().root()));
        }
    }

    /** @return the recomputed Merkle root for the hour, or null if the manifest is missing */
    private String verifyHour(LocalDate date, int hour, Report report) {
        Optional<Manifests.HourManifest> stored = manifests.readHour(date, hour);
        if (stored.isEmpty()) {
            report.problems.add("hour %02d: manifest missing".formatted(hour));
            return null;
        }

        Manifests.HourManifest manifest = stored.get();
        List<ArchiveInventory.ArchivedObject> present = inventory.listHour(date, hour);

        Set<String> sealedKeys = new HashSet<>();
        for (Manifests.ObjectEntry entry : manifest.objects()) {
            sealedKeys.add(entry.key());
        }

        Set<String> presentKeys = new HashSet<>();
        for (ArchiveInventory.ArchivedObject object : present) {
            presentKeys.add(object.key());

            if (!sealedKeys.contains(object.key())) {
                // Injected after the seal — the case Object Lock cannot prevent.
                report.problems.add("hour %02d: %s exists but was not sealed"
                        .formatted(hour, object.key()));
            }
        }

        List<MerkleTree.Leaf> leaves = new ArrayList<>(manifest.objects().size());

        for (Manifests.ObjectEntry entry : manifest.objects()) {
            if (!presentKeys.contains(entry.key())) {
                report.problems.add("hour %02d: %s was sealed but is missing"
                        .formatted(hour, entry.key()));
                continue;
            }

            String hash = entry.sha256();

            if (config.deepVerify()) {
                Optional<byte[]> body = inventory.download(entry.key());
                if (body.isEmpty()) {
                    report.problems.add("hour %02d: %s could not be read".formatted(hour, entry.key()));
                    continue;
                }
                String actual = sha256(body.get());
                report.objectsHashed++;

                if (!actual.equals(entry.sha256())) {
                    report.problems.add(
                            "hour %02d: %s content changed — sealed %s, now %s"
                                    .formatted(hour, entry.key(), entry.sha256(), actual));
                }
                hash = actual;
            }

            leaves.add(new MerkleTree.Leaf(entry.key(), hash));
            report.objectsChecked++;
        }

        manifest.partitions().forEach((partition, range) -> {
            if (!range.contiguous()) {
                report.notes.add("hour %02d p%s: offset gaps %s (dead-lettered records also appear here)"
                        .formatted(hour, partition, String.join(", ", range.gaps())));
            }
        });

        return MerkleTree.root(leaves);
    }

    private static String sha256(byte[] payload) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be available", e);
        }
    }

    /** Outcome of verifying one day. */
    public static final class Report {
        public final LocalDate date;
        public String dailyRoot;
        public boolean sealedLate;
        public int objectsChecked;
        public int objectsHashed;
        public final List<String> problems = new ArrayList<>();
        public final List<String> notes = new ArrayList<>();

        public Report(LocalDate date) {
            this.date = date;
        }

        public boolean intact() {
            return problems.isEmpty();
        }

        public void logTo(Logger logger) {
            notes.forEach(note -> logger.info("  note: {}", note));

            if (intact()) {
                logger.info("{} INTACT — {} objects verified{}, root {}",
                        date, objectsChecked,
                        objectsHashed > 0 ? " (%d re-hashed)".formatted(objectsHashed) : "",
                        dailyRoot);
                if (sealedLate) {
                    logger.warn("  this day was sealed late; the seal is weaker evidence");
                }
            } else {
                logger.error("{} FAILED VERIFICATION — {} problem(s)", date, problems.size());
                problems.forEach(problem -> logger.error("  {}", problem));
            }
        }
    }
}
