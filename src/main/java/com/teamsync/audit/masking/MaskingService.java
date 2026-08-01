package com.teamsync.audit.masking;

import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.domain.AuditEvent;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Redacts secrets and personal data before anything is written.
 *
 * <p>Masking lives here, centrally, rather than only in the producing library — because objects
 * written under Object Lock <b>cannot be deleted for the whole retention period</b>. One team
 * forgetting an annotation must not be able to put a card number into storage that nobody can
 * remove for seven years. The library's own masking is a first pass; this is the one that has to
 * hold.
 *
 * <p>Two independent strategies, because each catches what the other misses:
 * <ol>
 *   <li><b>By field name</b> — {@code password}, {@code token}, {@code ssn}. Catches secrets
 *       whose value looks unremarkable.</li>
 *   <li><b>By value shape</b> — card numbers, emails, JWTs, PEM blocks. Catches secrets hiding
 *       in an innocuously named field such as {@code note} or {@code comment}.</li>
 * </ol>
 */
@Service
public class MaskingService {

    /** 13–19 digits with optional space/dash grouping, not glued to other digits. */
    private static final Pattern CARD_NUMBER = Pattern.compile(
            "(?<!\\d)(?:\\d[ -]?){12,18}\\d(?!\\d)");

    private static final Pattern EMAIL = Pattern.compile(
            "[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}");

    private static final Pattern JWT = Pattern.compile(
            "eyJ[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]*");

    private static final Pattern PEM_BLOCK = Pattern.compile(
            "-----BEGIN[\\s\\S]*?-----END[^-]*-----");

    /** Bearer/basic credentials embedded in a header-like string. */
    private static final Pattern AUTH_HEADER = Pattern.compile(
            "(?i)\\b(bearer|basic)\\s+[A-Za-z0-9+/=._\\-]{8,}");

    /**
     * Guard against a hostile or buggy producer sending deeply nested JSON: recursion is bounded
     * so a crafted payload cannot exhaust the stack and take the consumer down.
     */
    private static final int MAX_DEPTH = 12;

    private final AuditProperties.Masking config;
    private final List<String> sensitiveFieldNames;

    public MaskingService(AuditProperties properties) {
        this.config = properties.masking();
        this.sensitiveFieldNames = config.sensitiveFieldNames().stream()
                .map(name -> name.toLowerCase(Locale.ROOT))
                .toList();
    }

    /** Returns a copy with {@code before}, {@code after} and {@code metadata} redacted. */
    public AuditEvent mask(AuditEvent event) {
        if (!config.enabled()) {
            return event;
        }

        Map<String, Object> before = maskMap(event.before(), 0);
        Map<String, Object> after = maskMap(event.after(), 0);
        Map<String, String> metadata = maskMetadata(event.metadata());

        boolean unchanged = before == event.before()
                && after == event.after()
                && metadata == event.metadata();

        return unchanged ? event : event.withMasked(before, after, metadata);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> maskMap(Map<String, Object> source, int depth) {
        if (source == null || source.isEmpty()) {
            return source;
        }
        if (depth >= MAX_DEPTH) {
            return Map.of("_truncated", "nesting deeper than " + MAX_DEPTH + " levels was dropped");
        }

        Map<String, Object> result = null;

        for (Map.Entry<String, Object> entry : source.entrySet()) {
            String key = entry.getKey();
            Object original = entry.getValue();
            Object masked;

            if (isSensitiveName(key)) {
                masked = redact(original);
            } else if (original instanceof Map<?, ?> nested) {
                masked = maskMap((Map<String, Object>) nested, depth + 1);
            } else if (original instanceof List<?> list) {
                masked = maskList(list, depth + 1);
            } else if (original instanceof String text) {
                masked = maskValue(text);
            } else {
                masked = original;
            }

            // Copy lazily: most events contain nothing sensitive, and allocating a new map for
            // every one of them would be the single hottest allocation in the pipeline.
            if (masked != original && result == null) {
                result = new LinkedHashMap<>(source);
            }
            if (result != null) {
                result.put(key, masked);
            }
        }

        return result == null ? source : result;
    }

    @SuppressWarnings("unchecked")
    private Object maskList(List<?> source, int depth) {
        if (source.isEmpty()) {
            return source;
        }
        if (depth >= MAX_DEPTH) {
            return List.of("_truncated");
        }

        List<Object> result = null;
        for (int i = 0; i < source.size(); i++) {
            Object original = source.get(i);
            Object masked;

            if (original instanceof Map<?, ?> nested) {
                masked = maskMap((Map<String, Object>) nested, depth + 1);
            } else if (original instanceof List<?> list) {
                masked = maskList(list, depth + 1);
            } else if (original instanceof String text) {
                masked = maskValue(text);
            } else {
                masked = original;
            }

            if (masked != original && result == null) {
                result = new ArrayList<>(source);
            }
            if (result != null) {
                result.set(i, masked);
            }
        }
        return result == null ? source : result;
    }

    private Map<String, String> maskMetadata(Map<String, String> source) {
        if (source == null || source.isEmpty()) {
            return source;
        }

        Map<String, String> result = null;
        for (Map.Entry<String, String> entry : source.entrySet()) {
            String value = entry.getValue();
            String masked = isSensitiveName(entry.getKey())
                    ? String.valueOf(redact(value))
                    : maskValue(value);

            if (!java.util.Objects.equals(masked, value) && result == null) {
                result = new LinkedHashMap<>(source);
            }
            if (result != null) {
                result.put(entry.getKey(), masked);
            }
        }
        return result == null ? source : result;
    }

    private boolean isSensitiveName(String fieldName) {
        if (fieldName == null) {
            return false;
        }
        String lower = fieldName.toLowerCase(Locale.ROOT);
        for (String sensitive : sensitiveFieldNames) {
            if (lower.contains(sensitive)) {
                return true;
            }
        }
        return false;
    }

    private String maskValue(String value) {
        if (!config.scanValues() || value == null || value.length() < 6) {
            return value;
        }

        String result = value;
        result = PEM_BLOCK.matcher(result).replaceAll(config.replacement());
        result = JWT.matcher(result).replaceAll(config.replacement());
        result = AUTH_HEADER.matcher(result).replaceAll(config.replacement());
        result = EMAIL.matcher(result).replaceAll(this::maskEmail);
        result = CARD_NUMBER.matcher(result).replaceAll(m -> maskTail(m.group()));
        return result;
    }

    /**
     * Keeps the domain. "Which company did this address belong to" is a legitimate audit
     * question; the individual's identity is not needed to answer it.
     */
    private String maskEmail(java.util.regex.MatchResult match) {
        String email = match.group();
        int at = email.indexOf('@');
        if (at <= 0) {
            return config.replacement();
        }
        String local = email.substring(0, at);
        String visible = local.substring(0, Math.min(1, local.length()));
        return java.util.regex.Matcher.quoteReplacement(visible + "***" + email.substring(at));
    }

    /**
     * Leaves the last few characters visible so an investigator can correlate "the card ending
     * 4242" with a payment record, without the number itself ever being stored.
     */
    private String maskTail(String value) {
        String digits = value.replaceAll("\\D", "");
        int keep = Math.min(config.visibleSuffixLength(), digits.length());
        String suffix = digits.substring(digits.length() - keep);
        return java.util.regex.Matcher.quoteReplacement("*".repeat(Math.max(0, digits.length() - keep)) + suffix);
    }

    /** Non-strings are replaced wholesale — the type itself can leak information. */
    private Object redact(Object value) {
        return value == null ? null : config.replacement();
    }
}
