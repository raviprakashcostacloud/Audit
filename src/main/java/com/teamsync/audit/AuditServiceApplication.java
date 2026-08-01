package com.teamsync.audit;

import com.teamsync.audit.config.AuditProperties;
import com.teamsync.audit.sealer.SealerProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.scheduling.annotation.EnableScheduling;

import java.time.Clock;

/**
 * Compliance audit trail service.
 *
 * <p>Consumes audit events from Kafka, validates and redacts them, then writes them to two
 * places: an immutable object store that is the system of record, and a search store that is a
 * rebuildable cache. Those two roles drive every failure-handling decision in the pipeline.
 */
@SpringBootApplication
@EnableConfigurationProperties({AuditProperties.class, SealerProperties.class})
@EnableScheduling
public class AuditServiceApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuditServiceApplication.class, args);
    }

    /**
     * Injected rather than calling {@code Instant.now()} inline, so clock-skew validation can be
     * tested deterministically instead of with sleeps.
     */
    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
