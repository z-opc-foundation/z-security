package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.Dfd;
import com.zifang.z.security.threatmodel.core.domain.DfdElement;
import com.zifang.z.security.threatmodel.core.domain.DfdElementKind;
import com.zifang.z.security.threatmodel.core.domain.DfdFlow;
import com.zifang.z.security.threatmodel.core.domain.StrideCategory;
import com.zifang.z.security.threatmodel.core.domain.Threat;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StrideAnalyzerTest {

    private final StrideAnalyzer analyzer = new StrideAnalyzer(ThreatTemplateCatalog.builtin());

    private static Dfd sampleDfd() {
        return new Dfd("订单系统",
                List.of(
                        new DfdElement("E1", "用户端", DfdElementKind.EXTERNAL_ENTITY, false, "外部"),
                        new DfdElement("P1", "订单服务", DfdElementKind.PROCESS, true, "后端组"),
                        new DfdElement("D1", "订单库", DfdElementKind.DATA_STORE, true, "后端组")),
                List.of(
                        new DfdFlow("F1", "E1", "P1", "下单请求", "HTTPS", true, false),
                        new DfdFlow("F2", "P1", "D1", "订单记录", "JDBC", false, false)));
    }

    @Test
    void externalEntityFlowYieldsSpoofingCandidates() {
        List<Threat> threats = analyzer.analyze(sampleDfd());
        assertTrue(threats.stream().anyMatch(t -> t.category() == StrideCategory.SPOOFING));
    }

    @Test
    void dataStoreTargetYieldsTamperingCandidates() {
        List<Threat> threats = analyzer.analyze(sampleDfd());
        assertTrue(threats.stream().anyMatch(t -> t.category() == StrideCategory.TAMPERING
                && "D1".equals(t.targetElementId())));
    }

    @Test
    void unencryptedFlowYieldsInformationDisclosure() {
        List<Threat> threats = analyzer.analyze(sampleDfd());
        assertTrue(threats.stream().anyMatch(t -> t.category() == StrideCategory.INFORMATION_DISCLOSURE));
    }

    @Test
    void everyThreatIsMarkedCandidate() {
        for (Threat t : analyzer.analyze(sampleDfd())) {
            assertTrue(t.candidate(), "STRIDE 推导的威胁必须标为候选：" + t.id());
        }
    }

    @Test
    void boundaryCrossingRaisesConfidence() {
        List<Threat> threats = analyzer.analyze(sampleDfd());
        Threat onBoundary = threats.stream()
                .filter(t -> "F1".equals(t.flowId()))
                .filter(t -> t.category() == StrideCategory.SPOOFING)
                .findFirst().orElseThrow();
        assertTrue(onBoundary.confidence() >= 60, "跨边界流的可信度应更高，实际 " + onBoundary.confidence());
    }

    @Test
    void countByCategorySumsToTotal() {
        List<Threat> threats = analyzer.analyze(sampleDfd());
        int sum = StrideAnalyzer.countByCategory(threats).values().stream().mapToInt(Integer::intValue).sum();
        assertEquals(threats.size(), sum);
        assertFalse(threats.isEmpty());
    }
}
