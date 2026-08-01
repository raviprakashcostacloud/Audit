package com.teamsync.audit.archive;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.ObjectWriter;
import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.config.JacksonConfig;
import com.teamsync.audit.domain.AuditEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ObjectLockMode;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;

/**
 * Writes batches as gzipped JSON Lines to any S3-compatible store, under Object Lock.
 *
 * <p><b>Why JSON Lines and not Parquet.</b> Trino reads it directly, it is trivially appendable,
 * and it stays readable by a human seven years from now with nothing but {@code gunzip}. Parquet
 * brings schema handling, row groups, and its own buffering — real work for a benefit that only
 * appears once cold-query volume is high. A nightly compaction job converts it later without
 * touching this class.
 *
 * <p><b>Why the SHA-256 goes into object metadata.</b> It costs one pass over bytes already in
 * memory, and it is exactly what an integrity sealer needs later to build a Merkle tree over the
 * archive — without having to re-download and re-hash every object.
 */
// Ingest-side bean. Absent under the "sealer" profile, which runs as a batch job against
// object storage alone and must not open a Kafka consumer or a search-store connection.
@Profile("!sealer")
@Component
public class ObjectStoreArchiveWriter implements ArchiveWriter {

    private static final Logger log = LoggerFactory.getLogger(ObjectStoreArchiveWriter.class);

    private static final String CONTENT_TYPE = "application/x-ndjson";
    private static final String CONTENT_ENCODING = "gzip";

    private final S3Client s3;
    private final ObjectWriter jsonWriter;
    private final AuditProperties.Archive config;
    private final ObjectLockMode lockMode;

    public ObjectStoreArchiveWriter(S3Client s3,
                                    @Qualifier(JacksonConfig.AUDIT_MAPPER) ObjectMapper mapper,
                                    AuditProperties properties) {
        this.s3 = s3;
        this.jsonWriter = mapper.writerFor(AuditEvent.class);
        this.config = properties.archive();
        this.lockMode = ObjectLockMode.fromValue(config.retentionMode().toUpperCase());

        if (lockMode == ObjectLockMode.UNKNOWN_TO_SDK_VERSION) {
            throw new IllegalStateException(
                    "audit.archive.retention-mode must be COMPLIANCE or GOVERNANCE, was: "
                            + config.retentionMode());
        }
        if (lockMode == ObjectLockMode.GOVERNANCE) {
            // Worth being loud about: GOVERNANCE can be overridden by any sufficiently
            // privileged user, which removes the guarantee the archive exists to provide.
            log.warn("Object Lock is set to GOVERNANCE. A privileged user can delete archived "
                    + "audit records. Use COMPLIANCE for any environment holding real data.");
        }
    }

    @Override
    public ArchiveWriteResult write(int partition,
                                    long firstOffset,
                                    long lastOffset,
                                    Instant windowStart,
                                    List<AuditEvent> events) throws ArchiveWriteException {

        if (events.isEmpty()) {
            throw new ArchiveWriteException("refusing to write an empty batch");
        }

        String key = ArchiveObjectKey.of(windowStart, partition, firstOffset);
        byte[] payload;
        try {
            payload = serialise(events);
        } catch (IOException e) {
            // Serialisation cannot be fixed by retrying, but the records must not be dropped
            // either — the caller turns this into an un-committed offset and, ultimately, a
            // dead-letter entry rather than silent loss.
            throw new ArchiveWriteException("failed to serialise batch for " + key, e);
        }

        String sha256 = sha256(payload);
        Instant retainUntil = Instant.now().plus(config.retentionDays(), ChronoUnit.DAYS);

        Map<String, String> metadata = new HashMap<>();
        metadata.put("record-count", Integer.toString(events.size()));
        metadata.put("kafka-partition", Integer.toString(partition));
        metadata.put("first-offset", Long.toString(firstOffset));
        metadata.put("last-offset", Long.toString(lastOffset));
        metadata.put("sha256", sha256);
        metadata.put("schema-version", events.getFirst().schemaVersion());

        PutObjectRequest request = PutObjectRequest.builder()
                .bucket(config.bucket())
                .key(key)
                .contentType(CONTENT_TYPE)
                .contentEncoding(CONTENT_ENCODING)
                .contentLength((long) payload.length)
                .metadata(metadata)
                .objectLockMode(lockMode)
                .objectLockRetainUntilDate(retainUntil)
                .build();

        try {
            s3.putObject(request, RequestBody.fromBytes(payload));
        } catch (S3Exception e) {
            throw new ArchiveWriteException(
                    "object store rejected %s (status %d): %s".formatted(
                            key, e.statusCode(), e.awsErrorDetails() == null
                                    ? e.getMessage() : e.awsErrorDetails().errorMessage()), e);
        } catch (RuntimeException e) {
            throw new ArchiveWriteException("failed to store " + key, e);
        }

        log.debug("archived {} records to {} ({} bytes)", events.size(), key, payload.length);
        return new ArchiveWriteResult(key, payload.length, sha256);
    }

    /**
     * One JSON object per line, gzipped. Streaming straight into the compressor avoids holding
     * both the plain and compressed forms of a 16 MB batch at once.
     */
    private byte[] serialise(List<AuditEvent> events) throws IOException {
        ByteArrayOutputStream compressed = new ByteArrayOutputStream(1 << 16);
        try (GZIPOutputStream gzip = new GZIPOutputStream(compressed, 1 << 16);
             Writer writer = new OutputStreamWriter(gzip, StandardCharsets.UTF_8)) {
            for (AuditEvent event : events) {
                writer.write(jsonWriter.writeValueAsString(event));
                writer.write('\n');
            }
        }
        return compressed.toByteArray();
    }

    private static String sha256(byte[] payload) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the JLS and must be present", e);
        }
    }
}
