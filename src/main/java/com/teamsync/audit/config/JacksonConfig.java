package com.teamsync.audit.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * A mapper dedicated to audit records, kept separate from the application's HTTP mapper so a
 * future change to API serialisation can never silently alter the on-disk archive format.
 */
@Configuration(proxyBeanMethods = false)
public class JacksonConfig {

    public static final String AUDIT_MAPPER = "auditObjectMapper";

    /**
     * Wire and archive format.
     *
     * <ul>
     *   <li><b>snake_case</b> — conventional for event payloads, and the column names Trino will
     *       eventually project over the archive.</li>
     *   <li><b>RFC 3339 timestamps</b> rather than epoch numbers. Slightly larger, but an archive
     *       that has to be readable in seven years should be readable by a human.</li>
     *   <li><b>Unknown properties ignored</b> so a newer producer never breaks this consumer —
     *       the same forward compatibility a schema registry would give.</li>
     * </ul>
     *
     * <p>Null omission is declared on the record itself rather than here, so the archive format
     * stays visible next to the fields it applies to.
     */
    @Bean(AUDIT_MAPPER)
    public ObjectMapper auditObjectMapper() {
        return JsonMapper.builder()
                .propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
                // Jackson 3 already defaults to ISO-8601, but the archive format is a long-lived
                // contract and is worth stating rather than inheriting.
                .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build();
    }
}
