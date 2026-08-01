package com.teamsync.audit.sealer;

/**
 * A seal could not be produced or read.
 *
 * <p>Always fatal to the run, and the process exits non-zero so the scheduler records a failed
 * job. A sealer that fails quietly is worse than one that does not run at all: the gap in the
 * evidence looks identical either way, but only the loud failure gets noticed.
 */
public class SealerException extends RuntimeException {

    public SealerException(String message, Throwable cause) {
        super(message, cause);
    }

    public SealerException(String message) {
        super(message);
    }
}
