package com.zifang.z.security.network.core.engine;

import com.zifang.z.security.network.core.domain.AuditFinding;
import com.zifang.z.security.network.core.domain.DefaultPolicy;
import com.zifang.z.security.network.core.domain.ExposureEntry;
import com.zifang.z.security.network.core.domain.FindingKind;
import com.zifang.z.security.network.core.domain.FirewallRule;
import com.zifang.z.security.network.core.domain.MatchResult;
import com.zifang.z.security.network.core.domain.MatchValue;
import com.zifang.z.security.network.core.domain.NetworkAuditReport;
import com.zifang.z.security.network.core.domain.NetworkSample;
import com.zifang.z.security.network.core.domain.PortRange;
import com.zifang.z.security.network.core.domain.Protocol;
import com.zifang.z.security.network.core.domain.RuleAction;
import com.zifang.z.security.network.core.domain.Ruleset;
import com.zifang.z.security.network.core.domain.SegmentationPolicy;
import com.zifang.z.security.network.core.domain.Zone;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FirewallAuditorTest {

    private final FirewallAuditor auditor = new FirewallAuditor();
    private final NetworkSample sample = new NetworkSampleLoader().load();

    @Test
    @DisplayName("内置样例：高危 4 / 高 4 / 中 4 / 提示 1，共 13 条发现")
    void builtinSampleCounts() {
        NetworkAuditReport report = auditor.audit(sample.ruleset(), sample.segmentation());

        assertEquals(12, report.ruleCount());
        assertEquals(DefaultPolicy.UNKNOWN, report.defaultPolicy());
        Map<String, Integer> counts = report.countBySeverity();
        assertEquals(4, counts.get("CRITICAL"));
        assertEquals(4, counts.get("HIGH"));
        assertEquals(4, counts.get("MEDIUM"));
        assertEquals(0, counts.get("LOW"));
        assertEquals(1, counts.get("INFO"));
        assertEquals(13, report.findings().size());

        Map<String, Object> summary = report.summaryView();
        assertEquals(12, summary.get("rules"));
        assertEquals(13, summary.get("totalFindings"));
        assertEquals(6, summary.get("exposedServices"));
        assertEquals(1, summary.get("shadowedRules"));
        assertEquals(1, summary.get("redundantRules"));
        assertEquals(2, summary.get("segmentationViolations"));
    }

    @Test
    @DisplayName("全放行 / 管理端口暴露 / 无日志按规则定位")
    void builtinSampleRuleFindings() {
        NetworkAuditReport report = auditor.audit(sample.ruleset(), sample.segmentation());

        assertEquals(List.of("R-12"), report.ruleIdsOf(FindingKind.ANY_ALLOW_SCOPE));
        assertEquals(List.of("R-03", "R-07", "R-12"), report.ruleIdsOf(FindingKind.ADMIN_PORT_EXPOSED));
        assertEquals(List.of("R-03", "R-06", "R-12"), report.ruleIdsOf(FindingKind.NO_LOG_ON_ALLOW));
        assertEquals(List.of("R-08"), report.ruleIdsOf(FindingKind.SHADOWED_RULE));
        assertEquals(List.of("R-09"), report.ruleIdsOf(FindingKind.REDUNDANT_RULE));
        assertEquals(List.of("R-06", "R-07"), report.ruleIdsOf(FindingKind.SEGMENTATION_VIOLATION));
        assertTrue(report.findings().stream().anyMatch(f -> f.kind() == FindingKind.MISSING_DEFAULT_DENY
                && f.severity().name().equals("HIGH") && f.ruleId() == null));
        assertEquals(1, report.findings().stream().filter(f -> f.kind() == FindingKind.REQUIRED_FLOW_MISSING).count());

        AuditFinding anyAllow = report.findings().stream()
                .filter(f -> f.ruleId() != null && f.ruleId().equals("R-12")
                        && f.kind() == FindingKind.ANY_ALLOW_SCOPE)
                .findFirst().orElseThrow();
        assertEquals("CRITICAL", anyAllow.severity().name());
        assertTrue(anyAllow.inferred());
    }

    @Test
    @DisplayName("暴露面均为规则推断（inferred=true），管理端口为 CRITICAL，公共服务为 INFO")
    void exposureIsInferred() {
        NetworkAuditReport report = auditor.audit(sample.ruleset(), sample.segmentation());

        assertEquals(6, report.exposure().size());
        assertTrue(report.exposure().stream().allMatch(ExposureEntry::inferred));
        ExposureEntry ssh = report.exposure().stream()
                .filter(e -> e.ruleId().equals("R-03")).findFirst().orElseThrow();
        assertEquals("CRITICAL", ssh.sensitivity());
        ExposureEntry https = report.exposure().stream()
                .filter(e -> e.ruleId().equals("R-02")).findFirst().orElseThrow();
        assertEquals("INFO", https.sensitivity());
        assertTrue(report.exposure().stream().anyMatch(e -> e.ruleId().equals("R-12")
                && e.portLabel().equals("all-ports") && e.sensitivity().equals("CRITICAL")));
    }

    @Test
    @DisplayName("缺省策略未声明 ⇒ UNKNOWN，绝不假设 deny；已声明 deny 则不报缺口")
    void defaultPolicySemantics() {
        NetworkAuditReport unknown = auditor.audit(sample.ruleset(), SegmentationPolicy.empty());
        assertTrue(unknown.findings().stream().anyMatch(f -> f.kind() == FindingKind.MISSING_DEFAULT_DENY
                && f.severity().name().equals("HIGH")));

        Ruleset declaredDeny = new Ruleset(List.of(), List.of(), DefaultPolicy.DECLARED_DENY);
        NetworkAuditReport denyReport = auditor.audit(declaredDeny, SegmentationPolicy.empty());
        assertTrue(denyReport.findings().isEmpty());

        Ruleset declaredAllow = new Ruleset(List.of(), List.of(), DefaultPolicy.DECLARED_ALLOW);
        NetworkAuditReport allowReport = auditor.audit(declaredAllow, SegmentationPolicy.empty());
        assertEquals(1, allowReport.findings().size());
        assertEquals(FindingKind.MISSING_DEFAULT_DENY, allowReport.findings().get(0).kind());
        assertEquals("CRITICAL", allowReport.findings().get(0).severity().name());
    }

    @Test
    @DisplayName("遮蔽与冗余只在完全包含时判：部分重叠不判")
    void shadowOnlyOnFullContainment() {
        Ruleset ruleset = new Ruleset(List.of(
                rule("A", 1, "internet", "dmz", "any", "10.10.0.0/24", Protocol.TCP, "80", RuleAction.ALLOW, true, true),
                rule("B", 2, "internet", "dmz", "10.99.0.0/24", "10.10.0.0/24", Protocol.TCP, "80", RuleAction.DENY, true, true)
        ), zones(), DefaultPolicy.DECLARED_DENY);
        NetworkAuditReport report = auditor.audit(ruleset, SegmentationPolicy.empty());
        assertEquals(List.of("B"), report.ruleIdsOf(FindingKind.SHADOWED_RULE));

        Ruleset partial = new Ruleset(List.of(
                rule("A", 1, "internet", "dmz", "10.0.0.0/8", "10.10.0.0/24", Protocol.TCP, "80", RuleAction.ALLOW, true, true),
                rule("B", 2, "internet", "dmz", "0.0.0.0/0", "10.10.0.0/24", Protocol.TCP, "80", RuleAction.DENY, true, true)
        ), zones(), DefaultPolicy.DECLARED_DENY);
        NetworkAuditReport partialReport = auditor.audit(partial, SegmentationPolicy.empty());
        assertTrue(partialReport.ruleIdsOf(FindingKind.SHADOWED_RULE).isEmpty());
        assertTrue(partialReport.ruleIdsOf(FindingKind.REDUNDANT_RULE).isEmpty());

        Ruleset portNotCovered = new Ruleset(List.of(
                rule("A", 1, "internet", "dmz", "any", "10.10.0.0/24", Protocol.TCP, "80", RuleAction.ALLOW, true, true),
                rule("B", 2, "internet", "dmz", "any", "10.10.0.0/24", Protocol.TCP, "80-443", RuleAction.DENY, true, true)
        ), zones(), DefaultPolicy.DECLARED_DENY);
        assertTrue(auditor.audit(portNotCovered, SegmentationPolicy.empty())
                .ruleIdsOf(FindingKind.SHADOWED_RULE).isEmpty());
    }

    @Test
    @DisplayName("LOG 动作只记日志不终止匹配")
    void matchFirstHitAndLogAccumulates() {
        MatchResult r1 = auditor.match(sample.ruleset(), "203.0.113.9", "10.10.0.5", Protocol.TCP, 80);
        assertEquals("R-01", r1.matchedRuleId());
        assertEquals(RuleAction.ALLOW, r1.action());

        MatchResult shadowed = auditor.match(sample.ruleset(), "10.99.0.5", "10.10.0.5", Protocol.TCP, 80);
        assertEquals("R-01", shadowed.matchedRuleId(), "被遮蔽的 R-08 永不命中");

        MatchResult redundant = auditor.match(sample.ruleset(), "10.1.2.3", "10.10.0.5", Protocol.TCP, 80);
        assertEquals("R-01", redundant.matchedRuleId(), "冗余的 R-09 永不命中");

        MatchResult fallbackAny = auditor.match(sample.ruleset(), "203.0.113.9", "10.20.0.5", Protocol.TCP, 8080);
        assertEquals("R-12", fallbackAny.matchedRuleId());

        Ruleset unknownFallback = new Ruleset(List.of(), zones(), DefaultPolicy.UNKNOWN);
        MatchResult unknown = auditor.match(unknownFallback, "203.0.113.9", "10.10.0.5", Protocol.UDP, 53);
        assertNull(unknown.matchedRuleId());
        assertNull(unknown.action(), "UNKNOWN 缺省策略不给动作结论");
        assertEquals("UNKNOWN", unknown.defaultPolicy());
        assertTrue(unknown.note().contains("不假设 deny"));

        Ruleset logThenAllow = new Ruleset(List.of(
                rule("L-1", 1, "dmz", "internal", "10.0.0.0/8", "10.20.0.0/24", Protocol.TCP, "8080", RuleAction.LOG, true, true),
                rule("A-1", 2, "dmz", "internal", "10.0.0.0/8", "10.20.0.0/24", Protocol.TCP, "8080", RuleAction.ALLOW, true, true)
        ), zones(), DefaultPolicy.DECLARED_DENY);
        MatchResult logged = auditor.match(logThenAllow, "10.10.0.5", "10.20.0.5", Protocol.TCP, 8080);
        assertEquals("A-1", logged.matchedRuleId());
        assertEquals(List.of("L-1"), logged.logRuleIds());
    }

    @Test
    @DisplayName("声明 DENY 时无命中返回 DENY；非法 IP/端口抛异常")
    void matchDeclaredDenyAndValidation() {
        Ruleset denied = new Ruleset(List.of(), zones(), DefaultPolicy.DECLARED_DENY);
        MatchResult result = auditor.match(denied, "10.0.0.1", "10.0.0.2", Protocol.TCP, 80);
        assertNull(result.matchedRuleId());
        assertEquals(RuleAction.DENY, result.action());
        assertEquals("DECLARED_DENY", result.defaultPolicy());

        try {
            auditor.match(denied, "10.0.0.1", "10.0.0.2", Protocol.TCP, 70000);
            throw new AssertionError("端口越界应抛异常");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("端口"));
        }
        try {
            auditor.match(denied, "not-an-ip", "10.0.0.2", Protocol.TCP, 80);
            throw new AssertionError("非法 IP 应抛异常");
        } catch (IllegalArgumentException expected) {
            assertNotNull(expected.getMessage());
        }
    }

    @Test
    @DisplayName("分段：禁放行命中 forbidden 判违规；LOG/DENY 不判；必需通路缺失只报 INFO")
    void segmentationSemantics() {
        SegmentationPolicy policy = new SegmentationPolicy(
                List.of(new SegmentationPolicy.Forbidden("dmz", "database", PortRange.parse("3306"), "DMZ 不得直连数据区")),
                List.of(new SegmentationPolicy.RequiredFlow("dmz", "internal", Protocol.TCP, PortRange.parse("8080")),
                        new SegmentationPolicy.RequiredFlow("internal", "database", Protocol.TCP, PortRange.parse("5432")))
        );
        Ruleset ruleset = new Ruleset(List.of(
                rule("S-1", 1, "dmz", "database", "10.10.0.0/24", "10.30.0.0/24", Protocol.TCP, "3306", RuleAction.ALLOW, true, true),
                rule("S-2", 2, "dmz", "database", "10.10.0.0/24", "10.30.0.0/24", Protocol.TCP, "3307", RuleAction.LOG, true, true),
                rule("S-3", 3, "dmz", "internal", "10.10.0.0/24", "10.20.0.0/24", Protocol.TCP, "8080", RuleAction.ALLOW, true, true)
        ), zones(), DefaultPolicy.DECLARED_DENY);
        NetworkAuditReport report = auditor.audit(ruleset, policy);

        assertEquals(List.of("S-1"), report.ruleIdsOf(FindingKind.SEGMENTATION_VIOLATION));
        assertEquals(1, report.findings().stream().filter(f -> f.kind() == FindingKind.REQUIRED_FLOW_MISSING).count());
        AuditFinding gap = report.findings().stream()
                .filter(f -> f.kind() == FindingKind.REQUIRED_FLOW_MISSING).findFirst().orElseThrow();
        assertEquals("INFO", gap.severity().name());
        assertTrue(gap.evidence().contains("internal -> database"));
    }

    @Test
    @DisplayName("未登记区域只报 UNSUPPORTED_VALUE，不按互联网可达推断")
    void unknownZoneIsNotTreatedAsInternet() {
        Ruleset ruleset = new Ruleset(List.of(
                rule("U-1", 1, "partner", "dmz", "10.10.0.0/24", "10.10.0.0/24", Protocol.TCP, "22", RuleAction.ALLOW, true, true)
        ), zones(), DefaultPolicy.DECLARED_DENY);
        NetworkAuditReport report = auditor.audit(ruleset, SegmentationPolicy.empty());

        assertEquals(List.of("U-1"), report.ruleIdsOf(FindingKind.UNSUPPORTED_VALUE));
        assertTrue(report.ruleIdsOf(FindingKind.ADMIN_PORT_EXPOSED).isEmpty());
        assertTrue(report.exposure().isEmpty());
    }

    private static FirewallRule rule(String id, int order, String from, String to, String src, String dst,
                                     Protocol protocol, String ports, RuleAction action, boolean enabled, boolean log) {
        return new FirewallRule(id, order, id, from, to, MatchValue.parse(src), MatchValue.parse(dst),
                protocol, PortRange.parse(ports), action, enabled, log);
    }

    private static List<Zone> zones() {
        return List.of(
                new Zone("internet", "互联网", 0, true),
                new Zone("dmz", "DMZ", 30, false),
                new Zone("internal", "业务内网", 60, false),
                new Zone("database", "数据区", 80, false),
                new Zone("management", "管理区", 90, false)
        );
    }
}
