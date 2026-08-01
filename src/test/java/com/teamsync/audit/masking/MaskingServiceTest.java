package com.teamsync.audit.masking;

import com.teamsync.audit.TestEvents;
import com.teamsync.audit.TestProperties;
import com.teamsync.audit.domain.AuditEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class MaskingServiceTest {

    private final MaskingService masking = new MaskingService(TestProperties.defaults());

    @Test
    @DisplayName("redacts by field name, whatever the value looks like")
    void redactsSensitiveFieldNames() {
        AuditEvent event = TestEvents.with(b -> b.after(Map.of(
                "username", "alex",
                "password", "hunter2",
                "apiKey", "abc123")));

        AuditEvent masked = masking.mask(event);

        assertThat(masked.after().get("username")).isEqualTo("alex");
        assertThat(masked.after().get("password")).isEqualTo("***REDACTED***");
        assertThat(masked.after().get("apiKey")).isEqualTo("***REDACTED***");
    }

    @Test
    @DisplayName("field-name matching is case-insensitive and matches substrings")
    void matchesFieldNamesLoosely() {
        AuditEvent event = TestEvents.with(b -> b.after(Map.of(
                "userPassword", "x", "SECRET_VALUE", "y", "api_key_v2", "z")));

        AuditEvent masked = masking.mask(event);

        assertThat(masked.after().values()).containsOnly("***REDACTED***");
    }

    @Test
    @DisplayName("catches secrets hiding in innocuously named fields")
    void redactsByValueShape() {
        // The reason value scanning exists: nobody would think to add "note" to a deny-list.
        AuditEvent event = TestEvents.with(b -> b.after(Map.of(
                "note", "customer paid with 4111 1111 1111 1111 yesterday")));

        AuditEvent masked = masking.mask(event);

        assertThat((String) masked.after().get("note")).doesNotContain("4111 1111 1111 1111");
        assertThat((String) masked.after().get("note")).contains("1111");
    }

    @Test
    @DisplayName("keeps the email domain, drops the individual")
    void masksEmailButKeepsDomain() {
        // "Which company was this" is a legitimate audit question; the person's identity is not
        // needed to answer it.
        AuditEvent event = TestEvents.with(b -> b.after(Map.of("contact", "alex.chen@acme.com")));

        AuditEvent masked = masking.mask(event);

        assertThat((String) masked.after().get("contact")).isEqualTo("a***@acme.com");
    }

    @Test
    void redactsJwtsAndBearerTokens() {
        AuditEvent event = TestEvents.with(b -> b.after(Map.of(
                "header", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123")));

        AuditEvent masked = masking.mask(event);

        assertThat((String) masked.after().get("header")).doesNotContain("eyJhbGci");
    }

    @Test
    void redactsNestedStructures() {
        AuditEvent event = TestEvents.with(b -> b.after(Map.of(
                "user", Map.of("name", "alex", "credentials", Map.of("password", "hunter2")))));

        AuditEvent masked = masking.mask(event);

        @SuppressWarnings("unchecked")
        Map<String, Object> user = (Map<String, Object>) masked.after().get("user");
        @SuppressWarnings("unchecked")
        Map<String, Object> credentials = (Map<String, Object>) user.get("credentials");

        assertThat(credentials.get("password")).isEqualTo("***REDACTED***");
        assertThat(user.get("name")).isEqualTo("alex");
    }

    @Test
    void redactsInsideLists() {
        AuditEvent event = TestEvents.with(b -> b.after(Map.of(
                "grants", List.of(Map.of("token", "abc"), Map.of("role", "VIEWER")))));

        AuditEvent masked = masking.mask(event);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> grants = (List<Map<String, Object>>) masked.after().get("grants");

        assertThat(grants.get(0).get("token")).isEqualTo("***REDACTED***");
        assertThat(grants.get(1).get("role")).isEqualTo("VIEWER");
    }

    @Test
    @DisplayName("bounded recursion survives a hostile payload")
    void doesNotOverflowOnDeepNesting() {
        Map<String, Object> deep = Map.of("leaf", "value");
        for (int i = 0; i < 200; i++) {
            deep = Map.of("level", deep);
        }
        final Map<String, Object> payload = deep;

        AuditEvent masked = masking.mask(TestEvents.with(b -> b.after(payload)));

        assertThat(masked).isNotNull();
    }

    @Test
    @DisplayName("a clean event is returned unchanged, without reallocating")
    void returnsSameInstanceWhenNothingIsSensitive() {
        // Most events contain nothing sensitive; copying every one of them would be the hottest
        // allocation in the pipeline.
        AuditEvent event = TestEvents.with(b -> b.after(Map.of("status", "ARCHIVED")));

        assertThat(masking.mask(event)).isSameAs(event);
    }

    @Test
    void masksMetadataToo() {
        AuditEvent event = TestEvents.with(b -> b.metadata(Map.of(
                "session_token", "abcdef123456", "region", "eu-west-1")));

        AuditEvent masked = masking.mask(event);

        assertThat(masked.metadata().get("session_token")).isEqualTo("***REDACTED***");
        assertThat(masked.metadata().get("region")).isEqualTo("eu-west-1");
    }

}
