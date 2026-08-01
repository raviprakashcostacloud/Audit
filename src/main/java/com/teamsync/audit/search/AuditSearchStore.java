package com.teamsync.audit.search;

import com.teamsync.audit.domain.AuditEvent;

import java.util.List;

/**
 * The searchable copy of the audit trail.
 *
 * <p>Deliberately one method wide. The search store is <b>never</b> the system of record — the
 * object archive is — so this contract stays narrow enough that swapping MongoDB for
 * Elasticsearch is a new adapter class and nothing else. Nothing store-specific
 * ({@code Document}, {@code IndexRequest}, query builders) may escape an implementation.
 *
 * <p>Implementations must be idempotent on {@code eventId}: at-least-once delivery means the same
 * event will occasionally arrive twice, and writing it twice must not produce two records.
 */
public interface AuditSearchStore {

    /**
     * Writes a batch, overwriting any existing record with the same {@code eventId}.
     *
     * @return the number of events accepted
     * @throws SearchStoreException if the batch was not written; the caller treats this as
     *                              non-fatal and parks the events on the retry topic, because a
     *                              rebuildable index must never block the archive
     */
    int upsertAll(List<AuditEvent> events) throws SearchStoreException;

    /** Human-readable name for logs and health output. */
    String describe();
}
