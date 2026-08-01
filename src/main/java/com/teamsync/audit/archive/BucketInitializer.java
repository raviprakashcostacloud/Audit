package com.teamsync.audit.archive;

import com.teamsync.audit.config.AuditProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.DefaultRetention;
import software.amazon.awssdk.services.s3.model.GetBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.GetObjectLockConfigurationRequest;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.NoSuchBucketException;
import software.amazon.awssdk.services.s3.model.ObjectLockConfiguration;
import software.amazon.awssdk.services.s3.model.ObjectLockEnabled;
import software.amazon.awssdk.services.s3.model.ObjectLockRetentionMode;
import software.amazon.awssdk.services.s3.model.ObjectLockRule;
import software.amazon.awssdk.services.s3.model.PutObjectLockConfigurationRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * Prepares the archive bucket and refuses to start if it cannot hold immutable data.
 *
 * <p>The startup check is deliberately fatal. A bucket without Object Lock accepts writes
 * perfectly happily and looks healthy in every dashboard — the defect only surfaces when someone
 * deletes records, or when an auditor asks for proof of immutability and there is none. Finding
 * that out during an audit rather than at boot is the failure mode this guards against.
 */
@Component
public class BucketInitializer {

    private static final Logger log = LoggerFactory.getLogger(BucketInitializer.class);

    private final S3Client s3;
    private final AuditProperties.Archive config;

    public BucketInitializer(S3Client s3, AuditProperties properties) {
        this.s3 = s3;
        this.config = properties.archive();
    }

    @EventListener(ApplicationReadyEvent.class)
    @Order(10)
    public void initialise() {
        String bucket = config.bucket();

        if (!bucketExists(bucket)) {
            if (!config.createBucketIfMissing()) {
                throw new IllegalStateException(
                        "archive bucket '%s' does not exist and audit.archive.create-bucket-if-missing is false"
                                .formatted(bucket));
            }
            createLockedBucket(bucket);
        }

        verifyObjectLock(bucket);
        verifyVersioning(bucket);

        log.info("archive ready: bucket={} endpoint={} lock={} retention={}d",
                bucket, config.endpoint(), config.retentionMode(), config.retentionDays());
    }

    private boolean bucketExists(String bucket) {
        try {
            s3.headBucket(HeadBucketRequest.builder().bucket(bucket).build());
            return true;
        } catch (NoSuchBucketException e) {
            return false;
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                return false;
            }
            throw new IllegalStateException(
                    "cannot reach object storage at %s: %s".formatted(config.endpoint(), e.getMessage()), e);
        }
    }

    private void createLockedBucket(String bucket) {
        // Object Lock can only be enabled at creation time. There is no way to add it to an
        // existing bucket, which is why an unlocked pre-existing bucket is a hard failure below
        // rather than something this method can repair.
        s3.createBucket(CreateBucketRequest.builder()
                .bucket(bucket)
                .objectLockEnabledForBucket(true)
                .build());

        s3.putObjectLockConfiguration(PutObjectLockConfigurationRequest.builder()
                .bucket(bucket)
                .objectLockConfiguration(ObjectLockConfiguration.builder()
                        .objectLockEnabled(ObjectLockEnabled.ENABLED)
                        .rule(ObjectLockRule.builder()
                                .defaultRetention(DefaultRetention.builder()
                                        .mode(ObjectLockRetentionMode.fromValue(
                                                config.retentionMode().toUpperCase()))
                                        .days(config.retentionDays())
                                        .build())
                                .build())
                        .build())
                .build());

        log.info("created bucket '{}' with Object Lock {} for {} days",
                bucket, config.retentionMode(), config.retentionDays());
    }

    private void verifyObjectLock(String bucket) {
        ObjectLockConfiguration configuration;
        try {
            configuration = s3.getObjectLockConfiguration(
                    GetObjectLockConfigurationRequest.builder().bucket(bucket).build())
                    .objectLockConfiguration();
        } catch (S3Exception e) {
            throw new IllegalStateException("""
                    Archive bucket '%s' has no Object Lock configuration, so archived audit \
                    records could be deleted or overwritten.

                    Object Lock cannot be enabled on an existing bucket — the bucket must be \
                    recreated with it enabled. Either drop '%s' and let this service recreate it, \
                    or point audit.archive.bucket at a bucket created with Object Lock.""".formatted(
                    bucket, bucket), e);
        }

        if (configuration == null || configuration.objectLockEnabled() != ObjectLockEnabled.ENABLED) {
            throw new IllegalStateException(
                    "archive bucket '%s' exists but Object Lock is not ENABLED".formatted(bucket));
        }
    }

    private void verifyVersioning(String bucket) {
        // Object Lock requires versioning; a store that reports lock enabled without versioning
        // is misconfigured in a way that silently weakens the guarantee.
        try {
            BucketVersioningStatus status = s3.getBucketVersioning(
                    GetBucketVersioningRequest.builder().bucket(bucket).build()).status();
            if (status != BucketVersioningStatus.ENABLED) {
                log.warn("bucket '{}' reports versioning status {} — Object Lock requires versioning",
                        bucket, status);
            }
        } catch (S3Exception e) {
            log.warn("could not read versioning status for '{}': {}", bucket, e.getMessage());
        }
    }
}
