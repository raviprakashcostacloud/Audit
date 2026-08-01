package com.teamsync.audit.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.retry.RetryMode;
import software.amazon.awssdk.http.apache.ApacheHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;

import java.net.URI;
import java.time.Duration;

/**
 * Object storage client.
 *
 * <p>Deliberately the plain AWS SDK {@code S3Client} rather than a vendor SDK. Everything here
 * — buckets, Object Lock, multipart — is standard S3 API surface, so moving from MinIO to
 * Scality (or to AWS) is a change of endpoint and credentials, not a change of code.
 */
@Configuration(proxyBeanMethods = false)
public class ObjectStorageConfig {

    @Bean(destroyMethod = "close")
    public S3Client s3Client(AuditProperties properties) {
        AuditProperties.Archive archive = properties.archive();

        return S3Client.builder()
                .endpointOverride(URI.create(archive.endpoint()))
                .region(Region.of(archive.region()))
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(archive.accessKey(), archive.secretKey())))
                .serviceConfiguration(S3Configuration.builder()
                        // Non-AWS S3 implementations are addressed by path, not by virtual host.
                        .pathStyleAccessEnabled(archive.pathStyleAccess())
                        .chunkedEncodingEnabled(false)
                        .build())
                .httpClientBuilder(ApacheHttpClient.builder()
                        .maxConnections(64)
                        .connectionTimeout(Duration.ofSeconds(10))
                        .socketTimeout(Duration.ofSeconds(60)))
                .overrideConfiguration(c -> c
                        .apiCallTimeout(Duration.ofMinutes(2))
                        .apiCallAttemptTimeout(Duration.ofSeconds(60))
                        // The SDK's own retries cover transient faults. Anything that survives
                        // them propagates, and the consumer then declines to commit — which is
                        // what keeps the archive complete.
                        .retryPolicy(RetryMode.STANDARD))
                .build();
    }
}
