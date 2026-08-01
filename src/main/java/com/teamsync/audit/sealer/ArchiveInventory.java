package com.teamsync.audit.sealer;

import com.teamsync.audit.archive.ArchiveObjectKey;
import com.teamsync.audit.config.AuditProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import software.amazon.awssdk.core.ResponseBytes;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.S3Object;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Reads the archive without downloading it.
 *
 * <p>Sealing needs each object's checksum, offsets and record count — all of which the ingest
 * path already wrote into object metadata. So a seal costs a {@code LIST} plus one {@code HEAD}
 * per object, and never transfers the payload. Over millions of objects that is the difference
 * between minutes and days, and it is why the writer spends a few microseconds computing a
 * SHA-256 it does not itself need.
 *
 * <p>Verification is the opposite trade: {@link #download} does fetch the bytes, because
 * confirming that content still matches its recorded hash is precisely the thing metadata alone
 * cannot tell you.
 */
@Component
public class ArchiveInventory {

    private static final Logger log = LoggerFactory.getLogger(ArchiveInventory.class);

    private final S3Client s3;
    private final String bucket;

    public ArchiveInventory(S3Client s3, AuditProperties properties) {
        this.s3 = s3;
        this.bucket = properties.archive().bucket();
    }

    /**
     * Every data object in one UTC hour, ordered by partition then first offset.
     *
     * <p>The order is part of the contract: the Merkle root depends on it, so an independent
     * verifier must be able to reproduce it from the keys alone. Sorting by the offsets encoded
     * in the key does exactly that, with no reliance on listing order.
     */
    public List<ArchivedObject> listHour(LocalDate date, int hour) {
        String prefix = ArchiveObjectKey.hourPrefix(date, hour);
        List<ArchivedObject> objects = new ArrayList<>();
        List<String> unrecognised = new ArrayList<>();

        for (S3Object summary : listAll(prefix)) {
            Optional<ArchiveObjectKey.Parsed> parsed = ArchiveObjectKey.parse(summary.key());
            if (parsed.isEmpty()) {
                unrecognised.add(summary.key());
                continue;
            }
            ArchivedObject object = describe(summary.key(), summary.size(), parsed.get());
            if (object != null) {
                objects.add(object);
            }
        }

        if (!unrecognised.isEmpty()) {
            // Never skip quietly. An unreadable key under a data prefix is either a bug or
            // something that does not belong in the bucket — and a sealer that ignores what it
            // cannot parse would certify an archive it never actually looked at.
            log.warn("{} object(s) under {} have unrecognised keys and were NOT sealed: {}",
                    unrecognised.size(), prefix,
                    unrecognised.subList(0, Math.min(5, unrecognised.size())));
        }

        objects.sort(Comparator.comparingInt(ArchivedObject::partition)
                .thenComparingLong(ArchivedObject::firstOffset));
        return objects;
    }

    /** Hours in this day that contain at least one data object. */
    public List<Integer> hoursWithData(LocalDate date) {
        List<Integer> hours = new ArrayList<>();
        for (S3Object summary : listAll(ArchiveObjectKey.dayPrefix(date))) {
            ArchiveObjectKey.parse(summary.key())
                    .filter(parsed -> !hours.contains(parsed.hour()))
                    .ifPresent(parsed -> hours.add(parsed.hour()));
        }
        hours.sort(Integer::compareTo);
        return hours;
    }

    public boolean exists(String key) {
        try {
            s3.headObject(HeadObjectRequest.builder().bucket(bucket).key(key).build());
            return true;
        } catch (NoSuchKeyException e) {
            return false;
        }
    }

    public Optional<byte[]> download(String key) {
        try {
            ResponseBytes<GetObjectResponse> response = s3.getObjectAsBytes(
                    GetObjectRequest.builder().bucket(bucket).key(key).build());
            return Optional.of(response.asByteArray());
        } catch (NoSuchKeyException e) {
            return Optional.empty();
        }
    }

    private ArchivedObject describe(String key, Long size, ArchiveObjectKey.Parsed parsed) {
        HeadObjectResponse head;
        try {
            head = s3.headObject(HeadObjectRequest.builder().bucket(bucket).key(key).build());
        } catch (NoSuchKeyException e) {
            // Listed a moment ago, gone now. Never expected under Object Lock, so it is worth
            // surfacing rather than skipping quietly.
            log.warn("object {} disappeared between listing and metadata read", key);
            return null;
        }

        Map<String, String> metadata = head.metadata();
        String sha256 = metadata.get("sha256");

        if (sha256 == null) {
            // Written by an older build, or by something other than this service. Either way the
            // sealer must not invent a hash for it.
            log.warn("object {} has no sha256 metadata and cannot be sealed", key);
            return null;
        }

        return new ArchivedObject(
                key,
                sha256,
                parsed.partition(),
                parsed.firstOffset(),
                parseLong(metadata.get("last-offset"), parsed.firstOffset()),
                parseInt(metadata.get("record-count")),
                size == null ? 0 : size);
    }

    private List<S3Object> listAll(String prefix) {
        List<S3Object> all = new ArrayList<>();
        String continuationToken = null;

        do {
            var request = ListObjectsV2Request.builder()
                    .bucket(bucket)
                    .prefix(prefix)
                    .maxKeys(1000)
                    .continuationToken(continuationToken)
                    .build();

            var response = s3.listObjectsV2(request);
            all.addAll(response.contents());
            continuationToken = Boolean.TRUE.equals(response.isTruncated())
                    ? response.nextContinuationToken() : null;

        } while (continuationToken != null);

        return all;
    }

    private static long parseLong(String value, long fallback) {
        try {
            return value == null ? fallback : Long.parseLong(value);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int parseInt(String value) {
        try {
            return value == null ? 0 : Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** One archived object as the sealer sees it: key, checksum and coverage, no payload. */
    public record ArchivedObject(
            String key,
            String sha256,
            int partition,
            long firstOffset,
            long lastOffset,
            int recordCount,
            long sizeBytes
    ) {
    }
}
