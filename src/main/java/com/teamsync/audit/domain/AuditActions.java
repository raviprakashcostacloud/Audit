package com.teamsync.audit.domain;

import java.util.regex.Pattern;

/**
 * Action naming: {@code RESOURCE_VERB}, verb in the past tense — {@code FILE_DELETED},
 * {@code PERMISSION_CHANGED}.
 *
 * <p>Bare verbs like {@code DELETE} are rejected: they do not say <i>what</i> was deleted, and
 * {@code action} is the field people filter on more than any other. Once two teams disagree on
 * naming, aggregate queries across services stop being trustworthy — so the convention is
 * enforced at ingest rather than left to code review.
 */
public final class AuditActions {

    /**
     * {@code RESOURCE_VERB} in SCREAMING_SNAKE_CASE, at least two segments.
     * Length is bounded so a malformed producer cannot write an unbounded index term.
     */
    public static final Pattern VALID_ACTION = Pattern.compile("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$");

    public static final int MAX_ACTION_LENGTH = 64;

    // ── file ──────────────────────────────────────────────────────────────────
    public static final String FILE_CREATED = "FILE_CREATED";
    public static final String FILE_VIEWED = "FILE_VIEWED";
    public static final String FILE_DOWNLOADED = "FILE_DOWNLOADED";
    public static final String FILE_UPDATED = "FILE_UPDATED";
    public static final String FILE_DELETED = "FILE_DELETED";
    public static final String FILE_RESTORED = "FILE_RESTORED";
    public static final String FILE_SHARED = "FILE_SHARED";
    public static final String FILE_UNSHARED = "FILE_UNSHARED";

    // ── folder ────────────────────────────────────────────────────────────────
    public static final String FOLDER_CREATED = "FOLDER_CREATED";
    public static final String FOLDER_DELETED = "FOLDER_DELETED";
    public static final String FOLDER_MOVED = "FOLDER_MOVED";

    // ── access control ────────────────────────────────────────────────────────
    public static final String PERMISSION_GRANTED = "PERMISSION_GRANTED";
    public static final String PERMISSION_REVOKED = "PERMISSION_REVOKED";
    public static final String PERMISSION_CHANGED = "PERMISSION_CHANGED";

    // ── session ───────────────────────────────────────────────────────────────
    public static final String USER_LOGGED_IN = "USER_LOGGED_IN";
    public static final String USER_LOGGED_OUT = "USER_LOGGED_OUT";
    public static final String USER_LOGIN_FAILED = "USER_LOGIN_FAILED";

    /** True if {@code action} follows the {@code RESOURCE_VERB} convention. */
    public static boolean isValid(String action) {
        return action != null
                && action.length() <= MAX_ACTION_LENGTH
                && VALID_ACTION.matcher(action).matches();
    }

    private AuditActions() {
    }
}
