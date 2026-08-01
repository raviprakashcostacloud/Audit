package com.teamsync.audit.validation;

import com.teamsync.audit.domain.AuditEvent;

import java.util.List;

/**
 * Outcome of validating one event.
 *
 * <p>The split between {@code violations} and {@code repairs} is the important part. In an audit
 * system, sending a record to the dead-letter topic leaves a hole in the trail — so only defects
 * that make the record meaningless or unsafe are fatal. Everything else is repaired in place and
 * counted, and the event still reaches the archive.
 *
 * @param event      the event to carry forward — repaired if any repairs were applied
 * @param violations fatal defects; non-empty means the record goes to the dead-letter topic
 * @param repairs    non-fatal corrections that were applied, for metrics and investigation
 */
public record ValidationResult(
        AuditEvent event,
        List<String> violations,
        List<String> repairs
) {

    public ValidationResult {
        violations = List.copyOf(violations);
        repairs = List.copyOf(repairs);
    }

    public boolean isValid() {
        return violations.isEmpty();
    }

    public boolean wasRepaired() {
        return !repairs.isEmpty();
    }

    /** Single-line summary suitable for a dead-letter header or a log line. */
    public String describeViolations() {
        return String.join("; ", violations);
    }
}
