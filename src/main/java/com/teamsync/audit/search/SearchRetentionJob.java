package com.teamsync.audit.search;

import com.teamsync.audit.config.AuditProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Drops search collections past the hot-retention window.
 *
 * <p>Dropping whole monthly collections rather than expiring documents individually: a TTL index
 * on this volume would spend all day deleting, and would not return disk promptly. A drop is a
 * metadata operation.
 *
 * <p>Deleting from the search index is safe precisely because it is <i>not</i> the system of
 * record — every event dropped here is still in the immutable archive, and a cold query over
 * object storage can always reach it.
 */
// Ingest-side bean. Absent under the "sealer" profile, which runs as a batch job against
// object storage alone and must not open a Kafka consumer or a search-store connection.
@Profile("!sealer")
@Component
public class SearchRetentionJob {

    private static final Logger log = LoggerFactory.getLogger(SearchRetentionJob.class);

    private static final DateTimeFormatter MONTH = DateTimeFormatter.ofPattern("yyyy_MM");

    private final MongoTemplate mongo;
    private final AuditProperties.Search config;
    private final Pattern collectionPattern;

    public SearchRetentionJob(MongoTemplate mongo, AuditProperties properties) {
        this.mongo = mongo;
        this.config = properties.search();
        this.collectionPattern = Pattern.compile(
                "^" + Pattern.quote(config.collectionPrefix()) + "_(\\d{4}_\\d{2})$");
    }

    /** Daily, shortly after midnight UTC. */
    @Scheduled(cron = "${audit.search.retention-cron:0 20 0 * * *}", zone = "UTC")
    public void dropExpiredCollections() {
        if (!config.enabled()) {
            return;
        }

        // Keep whole months: a collection is only dropped once every event it could contain is
        // beyond the retention window, so the boundary never truncates a month in use.
        String cutoff = MONTH.format(LocalDate.now(ZoneOffset.UTC)
                .minusDays(config.retentionDays())
                .withDayOfMonth(1)
                .minusMonths(1));

        Set<String> collections = mongo.getCollectionNames();
        for (String name : collections) {
            Matcher matcher = collectionPattern.matcher(name);
            if (matcher.matches() && matcher.group(1).compareTo(cutoff) < 0) {
                log.info("dropping expired search collection {} (retention {} days)",
                        name, config.retentionDays());
                mongo.getCollection(name).drop();
            }
        }
    }
}
