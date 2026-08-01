package com.teamsync.audit.search;

/**
 * Thrown when a batch could not be written to the search store.
 *
 * <p>Unlike {@link com.teamsync.audit.archive.ArchiveWriteException} this is <b>not</b> fatal to
 * the poll. The search index is a cache that can be rebuilt from the archive, so the events are
 * parked on the retry topic and the pipeline carries on. Blocking a compliance archive because a
 * convenience index is unavailable would be exactly backwards.
 */
public class SearchStoreException extends Exception {

    public SearchStoreException(String message, Throwable cause) {
        super(message, cause);
    }
}
