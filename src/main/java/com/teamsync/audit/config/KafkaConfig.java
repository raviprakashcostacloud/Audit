package com.teamsync.audit.config;

import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.common.serialization.ByteArrayDeserializer;
import org.apache.kafka.common.serialization.ByteArraySerializer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.springframework.boot.kafka.autoconfigure.KafkaProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.core.ConsumerFactory;
import org.springframework.kafka.core.DefaultKafkaConsumerFactory;
import org.springframework.kafka.core.DefaultKafkaProducerFactory;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.core.ProducerFactory;
import org.springframework.kafka.listener.ConsumerAwareRebalanceListener;
import org.springframework.kafka.listener.ContainerProperties;

import java.util.HashMap;
import java.util.Map;

/**
 * Kafka wiring for the ingest pipeline.
 *
 * <p>Values are deserialised as {@code byte[]} rather than into a typed object on purpose. A
 * deserialiser that throws leaves the container to decide what to do with a record it cannot even
 * name; parsing inside the listener means a malformed payload is an ordinary branch that ends in
 * the dead-letter topic with its offset, key and raw bytes intact.
 */
// Ingest-side bean. Absent under the "sealer" profile, which runs as a batch job against
// object storage alone and must not open a Kafka consumer or a search-store connection.
@Profile("!sealer")
@Configuration(proxyBeanMethods = false)
public class KafkaConfig {

    public static final String LISTENER_FACTORY = "auditListenerContainerFactory";

    @Bean
    public ConsumerFactory<String, byte[]> auditConsumerFactory(KafkaProperties properties) {
        Map<String, Object> config = new HashMap<>(properties.buildConsumerProperties());

        config.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class);
        config.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, ByteArrayDeserializer.class);

        // Offsets are committed by hand, only once a batch is in the archive. Auto-commit would
        // acknowledge records that are still sitting in a memory buffer.
        config.put(ConsumerConfig.ENABLE_AUTO_COMMIT_CONFIG, false);
        config.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");

        // Generous, because a poll must survive a slow object-store flush without the broker
        // deciding this consumer is dead and triggering a rebalance mid-write.
        config.put(ConsumerConfig.MAX_POLL_INTERVAL_MS_CONFIG, 300_000);
        config.put(ConsumerConfig.MAX_POLL_RECORDS_CONFIG, 2_000);
        config.put(ConsumerConfig.SESSION_TIMEOUT_MS_CONFIG, 45_000);
        config.put(ConsumerConfig.HEARTBEAT_INTERVAL_MS_CONFIG, 3_000);
        config.put(ConsumerConfig.FETCH_MIN_BYTES_CONFIG, 1024);
        config.put(ConsumerConfig.FETCH_MAX_WAIT_MS_CONFIG, 500);

        // Cooperative rebalancing: a rolling deploy then moves only the partitions that must
        // move, instead of stopping the world and reassigning everything.
        config.put(ConsumerConfig.PARTITION_ASSIGNMENT_STRATEGY_CONFIG,
                "org.apache.kafka.clients.consumer.CooperativeStickyAssignor");

        return new DefaultKafkaConsumerFactory<>(config);
    }

    @Bean(LISTENER_FACTORY)
    public ConcurrentKafkaListenerContainerFactory<String, byte[]> auditListenerContainerFactory(
            ConsumerFactory<String, byte[]> consumerFactory,
            KafkaProperties properties,
            ConsumerAwareRebalanceListener rebalanceListener) {

        var factory = new ConcurrentKafkaListenerContainerFactory<String, byte[]>();
        factory.setConsumerFactory(consumerFactory);
        factory.setBatchListener(true);
        factory.setConcurrency(properties.getListener().getConcurrency() == null
                ? 5 : properties.getListener().getConcurrency());

        ContainerProperties container = factory.getContainerProperties();
        container.setAckMode(ContainerProperties.AckMode.MANUAL);
        container.setConsumerRebalanceListener(rebalanceListener);

        // Idle events are published on the consumer thread, which is what lets the age-based
        // flush run without a scheduler and therefore without any locking: a partition's buffer
        // is still only ever touched by the thread that owns it.
        container.setIdleEventInterval(30_000L);
        container.setPollTimeout(3_000L);

        // Give in-flight work a chance to flush before the container is torn down.
        container.setShutdownTimeout(60_000L);
        container.setStopImmediate(false);

        return factory;
    }

    /**
     * Producer for the dead-letter and retry topics.
     *
     * <p>{@code acks=all} and idempotence, same as any producer writing audit data: these records
     * are the ones that already went wrong once, so losing them would leave no trace at all.
     */
    @Bean
    public ProducerFactory<String, byte[]> auditProducerFactory(KafkaProperties properties) {
        Map<String, Object> config = new HashMap<>(properties.buildProducerProperties());
        config.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class);
        config.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, ByteArraySerializer.class);
        config.put(ProducerConfig.ACKS_CONFIG, "all");
        config.put(ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG, true);
        config.put(ProducerConfig.MAX_IN_FLIGHT_REQUESTS_PER_CONNECTION, 5);
        config.put(ProducerConfig.RETRIES_CONFIG, Integer.MAX_VALUE);
        config.put(ProducerConfig.DELIVERY_TIMEOUT_MS_CONFIG, 120_000);
        config.put(ProducerConfig.COMPRESSION_TYPE_CONFIG, "zstd");
        config.put(ProducerConfig.LINGER_MS_CONFIG, 20);
        return new DefaultKafkaProducerFactory<>(config);
    }

    @Bean
    public KafkaTemplate<String, byte[]> auditKafkaTemplate(ProducerFactory<String, byte[]> factory) {
        return new KafkaTemplate<>(factory);
    }
}
