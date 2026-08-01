package com.teamsync.audit.domain;

/**
 * The result of the attempted action.
 *
 * <p>{@link #FAILURE} and {@link #DENIED} are deliberately separate: a failure is the system
 * not completing the work, a denial is the system refusing it. Only the latter is a security
 * signal, and conflating them makes "show me refused access attempts" unanswerable.
 */
public enum Outcome {

    /** The action completed. */
    SUCCESS,

    /** The action was permitted but did not complete (error, timeout, conflict). */
    FAILURE,

    /** The action was refused by authorization or policy. */
    DENIED
}
