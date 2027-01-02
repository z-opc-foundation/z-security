package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.CoverageAssessment;
import com.zifang.z.security.redteam.core.domain.CoverageStatus;
import com.zifang.z.security.redteam.core.domain.DetectionBacklog;
import com.zifang.z.security.redteam.core.domain.DetectionBacklogItem;
import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BacklogBuilderTest {

    private final ThreatProfileCatalog catalog = ThreatProfileCatalog.builtin();
    private final BacklogBuilder builder = new BacklogBuilder(catalog);

    private static ThreatHypothesis hypothesis(int priority, String... techniques) {
        List<String> ids = techniques == null || techniques.length == 0
                ? List.of("T1059") : List.of(techniques);
        return new ThreatHypothesis("H-T", "测试假设", "PROF-RANSOMWARE", "描述",
                ids, List.of("信号"), List.of("判定标准"), priority);
    }

    @Test
    void onlyGapsBecomeBacklogItems() {
        List<CoverageAssessment> assessments = List.of(
                new CoverageAssessment("T1059", CoverageStatus.COVERED, List.of("C1"), List.of(), List.of(), List.of()),
                new CoverageAssessment("T1003", CoverageStatus.UNCOVERED, List.of(), List.of(), List.of(),
                        List.of("无任何检测能力登记")));
        DetectionBacklog backlog = builder.build(hypothesis(5), assessments);
        assertEquals(1, backlog.size());
        assertEquals("T1003", backlog.items().get(0).technique());
    }

    @Test
    void uncoveredOutranksPartial() {
        List<CoverageAssessment> assessments = List.of(
                new CoverageAssessment("T1003", CoverageStatus.UNCOVERED, List.of(), List.of(), List.of(), List.of("x")),
                new CoverageAssessment("T1059", CoverageStatus.PARTIAL, List.of("C1"), List.of(), List.of(), List.of("y")));
        DetectionBacklog backlog = builder.build(hypothesis(5), assessments);
        assertEquals("T1003", backlog.items().get(0).technique());
        assertTrue(backlog.items().get(0).priority() > backlog.items().get(1).priority());
    }

    @Test
    void priorityIsBoundedToTen() {
        List<CoverageAssessment> assessments = List.of(
                new CoverageAssessment("T1003", CoverageStatus.UNCOVERED, List.of(), List.of(), List.of(), List.of("x")));
        DetectionBacklog backlog = builder.build(hypothesis(10), assessments);
        assertTrue(backlog.topPriority() <= 10);
    }

    @Test
    void suggestedRuleComesFromTechniqueDataSource() {
        List<CoverageAssessment> assessments = List.of(
                new CoverageAssessment("T1003", CoverageStatus.UNCOVERED, List.of(), List.of(), List.of(), List.of("x")));
        DetectionBacklogItem item = builder.build(hypothesis(5), assessments).items().get(0);
        assertTrue(item.suggestedDataSource().contains("PROCESS"));
        assertTrue(item.suggestedRule().contains("PROCESS"));
    }

    @Test
    void suggestedRuleIsMarkedAsDraft() {
        List<CoverageAssessment> assessments = List.of(
                new CoverageAssessment("T1003", CoverageStatus.UNCOVERED, List.of(), List.of(), List.of(), List.of("x")));
        DetectionBacklogItem item = builder.build(hypothesis(5), assessments).items().get(0);
        assertTrue(item.suggestedRule().contains("草稿"));
    }

    @Test
    void emptyGapsProduceEmptyBacklog() {
        List<CoverageAssessment> assessments = List.of(
                new CoverageAssessment("T1059", CoverageStatus.COVERED, List.of("C1"), List.of(), List.of(), List.of()));
        DetectionBacklog backlog = builder.build(hypothesis(5), assessments);
        assertEquals(0, backlog.size());
        assertEquals(0, backlog.topPriority());
    }

    @Test
    void rationaleExplainsWhyItMatters() {
        List<CoverageAssessment> assessments = List.of(
                new CoverageAssessment("T1003", CoverageStatus.UNCOVERED, List.of(), List.of(), List.of(), List.of("x")));
        DetectionBacklogItem item = builder.build(hypothesis(5), assessments).items().get(0);
        assertFalse(item.rationale().isBlank());
    }
}
