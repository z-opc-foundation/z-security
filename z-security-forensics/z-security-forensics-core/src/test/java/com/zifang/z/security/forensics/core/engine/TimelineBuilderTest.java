package com.zifang.z.security.forensics.core.engine;

import com.zifang.z.security.forensics.core.domain.Evidence;
import com.zifang.z.security.forensics.core.domain.EvidenceType;
import com.zifang.z.security.forensics.core.domain.TimelineEntry;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class TimelineBuilderTest {

    @Test
    void eventsAndEvidenceAreMergedInTimeOrder() {
        TimelineEntry later = TimelineBuilder.entry(Instant.ofEpochMilli(2_000L), "PROCESS", "后", "d", "e-2");
        TimelineEntry earlier = TimelineBuilder.entry(Instant.ofEpochMilli(1_000L), "LOGIN", "前", "d", "e-1");
        Evidence evidence = new Evidence("file:/tmp/x", EvidenceType.FILE, "/tmp/x", "abc", 3L,
                Instant.ofEpochMilli(1_500L), "dev-1", Map.of());

        List<TimelineEntry> timeline = TimelineBuilder.build(List.of(later, earlier), List.of(evidence));

        assertEquals(3, timeline.size());
        assertEquals("前", timeline.get(0).title());
        assertEquals("文件：/tmp/x", timeline.get(1).title());
        assertEquals("后", timeline.get(2).title());
    }

    @Test
    void evidenceWithoutDigestStillAppearsInTimeline() {
        Evidence evidence = new Evidence("file:/tmp/x", EvidenceType.FILE, "/tmp/x", null, 0L,
                Instant.ofEpochMilli(1_000L), "dev-1", Map.of("status", "MISSING"));

        List<TimelineEntry> timeline = TimelineBuilder.build(List.of(), List.of(evidence));

        assertEquals(1, timeline.size());
        assertEquals("无摘要", timeline.get(0).detail());
    }
}
