package com.teamsync.audit.archive;

import com.teamsync.audit.TestEvents;
import com.teamsync.audit.TestProperties;
import com.teamsync.audit.domain.AuditEvent;
import com.teamsync.audit.observability.AuditMetrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ArchiveBufferManagerTest {

    private static final TopicPartition P0 = new TopicPartition("audit.events.v1", 0);
    private static final TopicPartition P1 = new TopicPartition("audit.events.v1", 1);

    private RecordingWriter writer;
    private ArchiveBufferManager manager;

    @BeforeEach
    void setUp() {
        writer = new RecordingWriter();
        manager = new ArchiveBufferManager(writer, new AuditMetrics(new SimpleMeterRegistry()),
                TestProperties.withFlushTriggers(3, 10_000_000, Duration.ofMinutes(5)));
    }

    @Nested
    @DisplayName("flush triggers")
    class Triggers {

        @Test
        void flushesOnRecordCount() throws Exception {
            append(P0, 100);
            append(P0, 101);
            assertThat(writer.batches).isEmpty();

            append(P0, 102);

            assertThat(writer.batches).hasSize(1);
            assertThat(writer.batches.getFirst().firstOffset()).isEqualTo(100);
            assertThat(writer.batches.getFirst().lastOffset()).isEqualTo(102);
        }

        @Test
        void flushesOnByteCeiling() throws Exception {
            var small = new ArchiveBufferManager(writer,
                    new AuditMetrics(new SimpleMeterRegistry()),
                    TestProperties.withFlushTriggers(1_000_000, 500, Duration.ofMinutes(5)));

            small.append(P0, TestEvents.valid(), 0);
            small.append(P0, TestEvents.valid(), 1);

            assertThat(writer.batches).isNotEmpty();
        }

        @Test
        @DisplayName("age trigger fires even when the buffer is nearly empty")
        void flushesOnAge() throws Exception {
            // The trigger that saves low-volume deployments: a poll splits across every partition
            // the pod owns, so without it each object would hold a handful of records.
            var instant = new ArchiveBufferManager(writer,
                    new AuditMetrics(new SimpleMeterRegistry()),
                    TestProperties.withFlushTriggers(1_000_000, 10_000_000, Duration.ZERO));

            instant.append(P0, TestEvents.valid(), 42);

            assertThat(writer.batches).hasSize(1);
        }

        @Test
        @DisplayName("never lets an object straddle an hour boundary")
        void flushesOnHourRollover() throws Exception {
            // Otherwise a query pruned to hour=15 would silently miss records filed under hour=14.
            Instant firstHour = Instant.parse("2026-07-31T14:59:00Z");
            Instant nextHour = Instant.parse("2026-07-31T15:00:30Z");

            manager.append(P0, TestEvents.valid().withIngestedAt(firstHour), 10);
            manager.append(P0, TestEvents.valid().withIngestedAt(nextHour), 11);

            assertThat(writer.batches).hasSize(1);
            assertThat(writer.batches.getFirst().lastOffset()).isEqualTo(10);
        }

        @Test
        void keepsPartitionsIndependent() throws Exception {
            append(P0, 0);
            append(P1, 0);
            append(P0, 1);
            append(P0, 2);

            assertThat(writer.batches).hasSize(1);
            assertThat(writer.batches.getFirst().partition()).isZero();
        }
    }

    @Nested
    @DisplayName("commit watermark")
    class Watermark {

        @Test
        @DisplayName("stays at the first buffered offset while records are unflushed")
        void doesNotCommitBufferedRecords() throws Exception {
            append(P0, 100);
            append(P0, 101);

            var offsets = manager.committableOffsets(Set.of(P0));

            // Committing 102 here would acknowledge records that exist only in memory.
            assertThat(offsets.get(P0).offset()).isEqualTo(100);
        }

        @Test
        void advancesPastEverythingOnceFlushed() throws Exception {
            append(P0, 100);
            append(P0, 101);
            append(P0, 102);   // triggers the flush

            var offsets = manager.committableOffsets(Set.of(P0));

            assertThat(offsets.get(P0).offset()).isEqualTo(103);
        }

        @Test
        @DisplayName("dead-lettered records advance the watermark")
        void deadLetteredRecordsDoNotStallTheConsumer() {
            // Without this a batch made entirely of poison records would buffer nothing, flush
            // nothing, and the consumer would re-read the same offsets forever.
            manager.noteProcessed(P0, 50);
            manager.noteProcessed(P0, 51);

            var offsets = manager.committableOffsets(Set.of(P0));

            assertThat(offsets.get(P0).offset()).isEqualTo(52);
        }

        @Test
        @DisplayName("a buffered record holds the watermark behind a later dead letter")
        void watermarkRespectsOrdering() throws Exception {
            append(P0, 100);              // buffered, not yet durable
            manager.noteProcessed(P0, 101);   // dead-lettered

            var offsets = manager.committableOffsets(Set.of(P0));

            assertThat(offsets.get(P0).offset()).isEqualTo(100);
        }

        @Test
        @DisplayName("only reports partitions the calling consumer owns")
        void scopesToTheCallersAssignment() throws Exception {
            // One bean serves every listener thread; committing another thread's partition would
            // be rejected by the broker.
            append(P0, 10);
            append(P1, 20);

            assertThat(manager.committableOffsets(Set.of(P0))).containsOnlyKeys(P0);
        }
    }

    @Nested
    @DisplayName("failure recovery")
    class Recovery {

        @Test
        @DisplayName("rewinds to the start of the buffer, not the failing batch")
        void rewindCoversTheWholeBufferedWindow() throws Exception {
            // A buffer normally spans several polls. Rewinding only to the current batch would
            // leave everything buffered beforehand unreachable — a silent hole in the trail.
            append(P0, 500);
            append(P0, 501);

            var targets = manager.rewindTargetsAndDiscard(Set.of(P0));

            assertThat(targets.get(P0)).isEqualTo(500);
        }

        @Test
        void discardsBuffersSoRedeliveryDoesNotDuplicate() throws Exception {
            append(P0, 500);
            manager.rewindTargetsAndDiscard(Set.of(P0));

            assertThat(manager.hasBufferedRecords()).isFalse();
        }

        @Test
        void propagatesWriteFailures() {
            writer.failNext = true;

            assertThatThrownBy(() -> {
                append(P0, 0);
                append(P0, 1);
                append(P0, 2);
            }).isInstanceOf(ArchiveWriteException.class);
        }

        @Test
        void forgetsRevokedPartitions() throws Exception {
            append(P0, 10);

            manager.forget(Set.of(P0));

            assertThat(manager.committableOffsets(Set.of(P0))).isEmpty();
            assertThat(manager.hasBufferedRecords()).isFalse();
        }
    }

    private void append(TopicPartition partition, long offset) throws ArchiveWriteException {
        manager.append(partition, TestEvents.valid(), offset);
    }

    /** Captures what would have been written. */
    private static final class RecordingWriter implements ArchiveWriter {

        private final List<Batch> batches = new ArrayList<>();
        private boolean failNext;

        @Override
        public ArchiveWriteResult write(int partition, long firstOffset, long lastOffset,
                                        Instant windowStart, List<AuditEvent> events)
                throws ArchiveWriteException {
            if (failNext) {
                throw new ArchiveWriteException("simulated object store outage");
            }
            batches.add(new Batch(partition, firstOffset, lastOffset, events.size()));
            return new ArchiveWriteResult("key", 1024, "sha");
        }

        private record Batch(int partition, long firstOffset, long lastOffset, int records) {
        }
    }

}
