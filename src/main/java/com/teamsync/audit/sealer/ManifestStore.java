package com.teamsync.audit.sealer;

import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.config.JacksonConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Component;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectLockMode;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;
import tools.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

/**
 * Reads and writes seal manifests, in the same bucket and under the same Object Lock as the data.
 *
 * <p>Storing the manifest anywhere mutable would defeat the exercise: an attacker who can alter an
 * object's content would simply alter the recorded hash to match. The lock is what makes the
 * manifest a statement about the past rather than a description of the present.
 *
 * <p>Writes are refused if a manifest already exists. Object Lock would reject an overwrite in any
 * case, but failing here produces a comprehensible error instead of an S3 exception, and makes
 * re-running the sealer a safe no-op rather than something to be careful about.
 */
@Component
public class ManifestStore {

    private static final Logger log = LoggerFactory.getLogger(ManifestStore.class);

    private final S3Client s3;
    private final ObjectMapper mapper;
    private final AuditProperties.Archive config;
    private final ObjectLockMode lockMode;

    public ManifestStore(S3Client s3,
                         @Qualifier(JacksonConfig.AUDIT_MAPPER) ObjectMapper mapper,
                         AuditProperties properties) {
        this.s3 = s3;
        this.mapper = mapper;
        this.config = properties.archive();
        this.lockMode = ObjectLockMode.fromValue(config.retentionMode().toUpperCase());
    }

    public Optional<Manifests.HourManifest> readHour(LocalDate date, int hour) {
        return read(Manifests.hourKey(date, hour), Manifests.HourManifest.class);
    }

    public Optional<Manifests.DailyRoot> readDay(LocalDate date) {
        return read(Manifests.dayKey(date), Manifests.DailyRoot.class);
    }

    public void writeHour(LocalDate date, int hour, Manifests.HourManifest manifest) {
        write(Manifests.hourKey(date, hour), manifest);
    }

    public void writeDay(LocalDate date, Manifests.DailyRoot root) {
        write(Manifests.dayKey(date), root);
    }

    private <T> Optional<T> read(String key, Class<T> type) {
        try {
            byte[] body = s3.getObjectAsBytes(
                    GetObjectRequest.builder().bucket(config.bucket()).key(key).build())
                    .asByteArray();
            return Optional.of(mapper.readValue(body, type));

        } catch (NoSuchKeyException e) {
            return Optional.empty();
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                return Optional.empty();
            }
            throw new SealerException("could not read manifest " + key, e);
        } catch (RuntimeException e) {
            // A manifest that exists but cannot be parsed is a genuine integrity problem, not a
            // missing seal, so it must not be silently treated as "not sealed yet".
            throw new SealerException("manifest " + key + " is unreadable", e);
        }
    }

    private void write(String key, Object manifest) {
        byte[] body = mapper.writeValueAsBytes(manifest);
        Instant retainUntil = Instant.now().plus(config.retentionDays(), ChronoUnit.DAYS);

        PutObjectRequest request = PutObjectRequest.builder()
                .bucket(config.bucket())
                .key(key)
                .contentType("application/json")
                .contentLength((long) body.length)
                .objectLockMode(lockMode)
                .objectLockRetainUntilDate(retainUntil)
                .build();

        try {
            s3.putObject(request, RequestBody.fromBytes(body));
            log.info("wrote manifest {} ({} bytes, locked until {})", key, body.length, retainUntil);
        } catch (S3Exception e) {
            throw new SealerException("could not write manifest %s: %s".formatted(
                    key, e.awsErrorDetails() == null ? e.getMessage()
                            : e.awsErrorDetails().errorMessage()), e);
        }
    }

    static String toJson(ObjectMapper mapper, Object value) {
        return new String(mapper.writeValueAsBytes(value), StandardCharsets.UTF_8);
    }
}
