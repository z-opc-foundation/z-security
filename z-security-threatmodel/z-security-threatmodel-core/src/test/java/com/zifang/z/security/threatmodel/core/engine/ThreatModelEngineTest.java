package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.Dfd;
import com.zifang.z.security.threatmodel.core.domain.DfdElement;
import com.zifang.z.security.threatmodel.core.domain.DfdElementKind;
import com.zifang.z.security.threatmodel.core.domain.DfdFlow;
import com.zifang.z.security.threatmodel.core.domain.RiskRegister;
import com.zifang.z.security.threatmodel.core.report.ControlMatrixCsvWriter;
import com.zifang.z.security.threatmodel.core.report.JsonReportWriter;
import com.zifang.z.security.threatmodel.core.report.MarkdownReportWriter;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ThreatModelEngineTest {

    private final ThreatModelEngine engine = new ThreatModelEngine(
            new StrideAnalyzer(ThreatTemplateCatalog.builtin()),
            new AttackTreeEvaluator(),
            new CoverageAnalyzer());

    private static Dfd sampleDfd() {
        return new Dfd("订单系统",
                List.of(
                        new DfdElement("E1", "用户端", DfdElementKind.EXTERNAL_ENTITY, false, "外部"),
                        new DfdElement("P1", "订单服务", DfdElementKind.PROCESS, true, "后端组"),
                        new DfdElement("D1", "订单库", DfdElementKind.DATA_STORE, true, "后端组")),
                List.of(new DfdFlow("F1", "E1", "P1", "下单请求", "HTTPS", true, false)));
    }

    @Test
    void modelProducesRegisterWithThreats() {
        RiskRegister register = engine.model(sampleDfd(), List.of());
        assertEquals("订单系统", register.systemName());
        assertTrue(register.threats().size() >= 3);
        assertEquals(0, register.matrix().coverageRatio());
        assertTrue(register.matrix().uncoveredThreats().size() == register.threats().size());
    }

    @Test
    void threatsAreSortedBySeverity() {
        RiskRegister register = engine.model(sampleDfd(), List.of());
        List<com.zifang.z.security.threatmodel.core.domain.Threat> sorted = register.bySeverity();
        for (int i = 1; i < sorted.size(); i++) {
            assertTrue(sorted.get(i - 1).level().ordinal() >= sorted.get(i).level().ordinal());
        }
    }

    @Test
    void markdownReportLeadsWithGaps() {
        RiskRegister register = engine.model(sampleDfd(), List.of());
        String md = new MarkdownReportWriter().write(register);
        int gapIndex = md.indexOf("未覆盖的威胁");
        int listIndex = md.indexOf("候选威胁清单");
        assertTrue(gapIndex >= 0 && listIndex > gapIndex, "报告必须先讲缺口");
        assertTrue(md.contains("候选攻击面"));
    }

    @Test
    void csvMatrixHasOneRowPerThreat() {
        RiskRegister register = engine.model(sampleDfd(), List.of());
        String csv = new ControlMatrixCsvWriter().write(register);
        long lines = csv.lines().filter(l -> !l.isBlank()).count();
        assertEquals(register.threats().size() + 1, lines);
        assertTrue(csv.startsWith("威胁号,类别"));
    }

    @Test
    void jsonReportIsValid() {
        RiskRegister register = engine.model(sampleDfd(), List.of());
        String json = new JsonReportWriter().write(register);
        assertTrue(json.contains("\"threats\""));
        assertTrue(json.contains("\"coverageRatio\""));
    }
}
