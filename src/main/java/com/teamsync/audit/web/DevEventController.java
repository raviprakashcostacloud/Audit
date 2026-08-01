package com.teamsync.audit.web;

import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.config.JacksonConfig;
import com.teamsync.audit.domain.ActorType;
import com.teamsync.audit.domain.AuditActions;
import com.teamsync.audit.domain.AuditEvent;
import com.teamsync.audit.domain.Outcome;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Publishes sample events so the pipeline can be exercised end to end without a producing service.
 *
 * <p><b>Only active under the {@code dev} profile.</b> An endpoint that injects arbitrary audit
 * records is precisely what must not exist in production — an audit trail anyone can write to
 * proves nothing.
 */
@RestController
@RequestMapping("/dev/events")
@Profile("dev")
public class DevEventController {

    private static final Logger log = LoggerFactory.getLogger(DevEventController.class);

    private static final String[] ACTIONS = {
            AuditActions.FILE_DELETED, AuditActions.FILE_SHARED,
            AuditActions.PERMISSION_CHANGED, AuditActions.FILE_DOWNLOADED,
            AuditActions.USER_LOGGED_IN
    };

    private final KafkaTemplate<String, byte[]> kafka;
    private final ObjectMapper mapper;
    private final String topic;

    public DevEventController(KafkaTemplate<String, byte[]> kafka,
                              @Qualifier(JacksonConfig.AUDIT_MAPPER) ObjectMapper mapper,
                              AuditProperties properties) {
        this.kafka = kafka;
        this.mapper = mapper;
        this.topic = properties.topics().events();
        log.warn("dev event endpoint is enabled at POST /dev/events — never enable this in production");
    }

    /**
     * {@code POST /dev/events?count=100} — publishes {@code count} realistic events.
     *
     * <p>Includes a share of failures and a payload containing a card number and a password, so a
     * single call exercises validation, masking, buffering and both sinks.
     */
    @PostMapping
    public Map<String, Object> emit(@RequestParam(defaultValue = "10") int count) {
        if (count < 1 || count > 100_000) {
            throw new IllegalArgumentException("count must be between 1 and 100000");
        }

        var random = ThreadLocalRandom.current();
        for (int i = 0; i < count; i++) {
            AuditEvent event = sample(random);
            kafka.send(topic, event.partitionKey(), mapper.writeValueAsBytes(event));
        }
        kafka.flush();

        return Map.of("published", count, "topic", topic);
    }

    private AuditEvent sample(ThreadLocalRandom random) {
        boolean failed = random.nextInt(10) == 0;
        String resourceId = String.valueOf(random.nextInt(1, 500));

        Map<String, Object> before = new LinkedHashMap<>();
        before.put("visibility", "PRIVATE");
        before.put("sizeBytes", random.nextInt(1_000, 5_000_000));

        Map<String, Object> after = new LinkedHashMap<>();
        after.put("visibility", "SHARED");
        // Deliberately sensitive: proves the masking stage actually ran before anything was
        // written to a store that cannot be edited afterwards.
        after.put("password", "hunter2");
        after.put("note", "billed card 4111 1111 1111 1111 to owner@acme.com");

        return new AuditEvent(
                UUID.randomUUID().toString(),
                AuditEvent.CURRENT_SCHEMA_VERSION,
                Instant.now(),
                null,
                "acme",
                "drive-" + random.nextInt(1, 4),
                "dev-harness",
                "0.0.1-SNAPSHOT",
                ActorType.USER,
                "user-" + random.nextInt(1, 50),
                "Test User",
                random.nextBoolean() ? "EDITOR" : "VIEWER",
                "10.0.%d.%d".formatted(random.nextInt(256), random.nextInt(256)),
                "Mozilla/5.0 (dev-harness)",
                "sess-" + UUID.randomUUID(),
                ACTIONS[random.nextInt(ACTIONS.length)],
                "file",
                resourceId,
                "document-" + resourceId + ".pdf",
                before,
                after,
                failed ? Outcome.DENIED : Outcome.SUCCESS,
                failed ? "insufficient permissions" : null,
                true,
                false,
                "CONFIDENTIAL",
                UUID.randomUUID().toString(),
                "req-" + random.nextInt(100_000),
                Map.of("source", "dev-harness"));
    }
}
