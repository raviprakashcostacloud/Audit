package com.teamsync.audit.archive;

/**
 * Thrown when a batch could not be durably stored.
 *
 * <p>This is always fatal to the current poll: the consumer must decline to commit so Kafka
 * redelivers the records. Losing an archived event is a compliance breach, so there is no
 * "carry on regardless" path here — unlike the search store, which is allowed to fall behind.
 */
public class ArchiveWriteException extends Exception {

    public ArchiveWriteException(String message, Throwable cause) {
        super(message, cause);
    }

    public ArchiveWriteException(String message) {
        super(message);
    }
}
