package com.teamsync.audit.domain;

/**
 * Who performed the action.
 *
 * <p>Distinguishing a human from an automated process is the first question in every real
 * investigation: a {@link #SERVICE} deleting ten thousand files is routine, a {@link #USER}
 * doing the same is an incident.
 */
public enum ActorType {

    /** A human, authenticated. */
    USER,

    /** Another service acting under its own identity (service account, machine token). */
    SERVICE,

    /** Platform-initiated with no caller: scheduled jobs, retention sweeps, migrations. */
    SYSTEM,

    /** Unauthenticated caller. Expected for failed logins and public endpoints. */
    ANONYMOUS
}
