package com.teamsync.audit.archive;

import com.teamsync.audit.domain.AuditEvent;

import java.time.Instant;
import java.util.List;

/**
 * Writes a batch of events to immutable storage.
 *
 * <p>The interface is intentionally one method wide. The archive is the system of record, and
 * keeping the contract this narrow is what lets the backing store change — MinIO in development,
 * Scality in production, S3 in the cloud — without touching the ingest pipeline.
 *
 * <p>Implementations must be <b>idempotent for a given batch</b>: writing the same partition and
 * offset range twice must leave the archive in the same state as writing it once.
 */
public interface ArchiveWriter {

    /**
     * @param partition   Kafka partition the batch came from
     * @param firstOffset offset of the first record, inclusive
     * @param lastOffset  offset of the last record, inclusive
     * @param windowStart timestamp used for the {@code dt=}/{@code hour=} prefixes
     * @param events      records to write, in offset order
     * @return the stored object's key and size
     * @throws ArchiveWriteException if the batch was not durably stored; the caller must not
     *                               commit its offsets
     */
    ArchiveWriteResult write(int partition,
                             long firstOffset,
                             long lastOffset,
                             Instant windowStart,
                             List<AuditEvent> events) throws ArchiveWriteException;

    /** Result of one successful write. */
    record ArchiveWriteResult(String objectKey, long compressedBytes, String sha256) {
    }
}
