package com.zifang.z.security.network.core.engine;

import com.zifang.z.security.network.core.domain.DefaultPolicy;
import com.zifang.z.security.network.core.domain.NetworkSample;
import com.zifang.z.security.network.core.domain.Protocol;
import com.zifang.z.security.network.core.domain.RuleAction;
import com.zifang.z.security.network.core.domain.Ruleset;
import com.zifang.z.security.network.core.domain.SegmentationPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetworkSpecParserTest {

    @Test
    @DisplayName("内置样例可完整装载：5 区域 / 12 规则 / UNKNOWN 缺省 / 3 禁用对 / 4 必需通路")
    void sampleLoadsCompletely() {
        NetworkSample sample = new NetworkSampleLoader().load();
        Ruleset ruleset = sample.ruleset();
        SegmentationPolicy segmentation = sample.segmentation();

        assertEquals(12, ruleset.rules().size());
        assertEquals(5, ruleset.zones().size());
        assertEquals(DefaultPolicy.UNKNOWN, ruleset.defaultPolicy());
        assertTrue(ruleset.zone("internet").orElseThrow().internetFacing());
        assertFalse(ruleset.zone("dmz").orElseThrow().internetFacing());
        assertEquals(3, segmentation.forbidden().size());
        assertEquals(4, segmentation.requiredFlows().size());
        assertEquals("R-01", ruleset.rules().get(0).ruleId());
        assertEquals(1, ruleset.rules().get(0).order());
        assertEquals("R-12", ruleset.rules().get(11).ruleId());
    }

    @Test
    @DisplayName("解析默认值：缺省 src/dst 为 any、协议 ANY、端口 any、enabled=true、无 ruleId 自动编号")
    void parserDefaults() {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("defaultPolicy", "DECLARED_DENY");
        root.put("rules", List.of(Map.of("fromZone", "internet", "toZone", "dmz", "action", "allow")));

        Ruleset ruleset = NetworkSpecParser.parseRuleset(root);

        assertEquals(DefaultPolicy.DECLARED_DENY, ruleset.defaultPolicy());
        var rule = ruleset.rules().get(0);
        assertEquals("R-1", rule.ruleId());
        assertEquals(1, rule.order());
        assertTrue(rule.src().isAny());
        assertTrue(rule.dst().isAny());
        assertEquals(Protocol.ANY, rule.protocol());
        assertTrue(rule.ports().isAny());
        assertEquals(RuleAction.ALLOW, rule.action());
        assertTrue(rule.enabled());
        assertFalse(rule.log());
    }

    @Test
    @DisplayName("未声明 defaultPolicy 解析为 UNKNOWN")
    void missingDefaultPolicyIsUnknown() {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("rules", List.of());
        Ruleset ruleset = NetworkSpecParser.parseRuleset(root);
        assertEquals(DefaultPolicy.UNKNOWN, ruleset.defaultPolicy());
    }

    @Test
    @DisplayName("规则按 order 升序排序，order 重复拒绝")
    void orderSortingAndDuplicateRejection() {
        Map<String, Object> r2 = ruleMap("R-2", 2, "ALLOW");
        Map<String, Object> r1 = ruleMap("R-1", 1, "DENY");
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("defaultPolicy", "DECLARED_DENY");
        root.put("rules", List.of(r2, r1));

        Ruleset sorted = NetworkSpecParser.parseRuleset(root);
        assertEquals("R-1", sorted.rules().get(0).ruleId());
        assertEquals("R-2", sorted.rules().get(1).ruleId());

        List<Object> duplicated = new ArrayList<>();
        duplicated.add(ruleMap("R-1", 1, "ALLOW"));
        duplicated.add(ruleMap("R-2", 1, "DENY"));
        Map<String, Object> dupRoot = new LinkedHashMap<>();
        dupRoot.put("defaultPolicy", "DECLARED_DENY");
        dupRoot.put("rules", duplicated);
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> NetworkSpecParser.parseRuleset(dupRoot));
        assertTrue(ex.getMessage().contains("order"));
    }

    @Test
    @DisplayName("非法结构/动作/端口/CIDR 一律抛 IllegalArgumentException，不静默降级")
    void invalidInputsThrow() {
        assertThrows(IllegalArgumentException.class, () -> NetworkSpecParser.parseRuleset(null));

        Map<String, Object> missingRules = new LinkedHashMap<>();
        missingRules.put("defaultPolicy", "DECLARED_DENY");
        assertThrows(IllegalArgumentException.class, () -> NetworkSpecParser.parseRuleset(missingRules));

        Map<String, Object> missingAction = new LinkedHashMap<>();
        missingAction.put("fromZone", "internet");
        missingAction.put("toZone", "dmz");
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("rules", List.of(missingAction));
        assertThrows(IllegalArgumentException.class, () -> NetworkSpecParser.parseRuleset(root));

        Map<String, Object> badAction = ruleMap("R-1", 1, "PERMIT");
        Map<String, Object> badActionRoot = new LinkedHashMap<>();
        badActionRoot.put("rules", List.of(badAction));
        assertThrows(IllegalArgumentException.class, () -> NetworkSpecParser.parseRuleset(badActionRoot));

        Map<String, Object> badPort = ruleMap("R-1", 1, "ALLOW");
        badPort.put("ports", "99999");
        Map<String, Object> badPortRoot = new LinkedHashMap<>();
        badPortRoot.put("rules", List.of(badPort));
        assertThrows(IllegalArgumentException.class, () -> NetworkSpecParser.parseRuleset(badPortRoot));

        Map<String, Object> badCidr = ruleMap("R-1", 1, "ALLOW");
        badCidr.put("src", "10.0.0.0/33");
        Map<String, Object> badCidrRoot = new LinkedHashMap<>();
        badCidrRoot.put("rules", List.of(badCidr));
        assertThrows(IllegalArgumentException.class, () -> NetworkSpecParser.parseRuleset(badCidrRoot));

        assertThrows(IllegalArgumentException.class, () -> NetworkSpecParser.parseZones("not-a-list"));
        assertThrows(IllegalArgumentException.class, () -> NetworkSpecParser.parseSegmentation("bad"));
    }

    @Test
    @DisplayName("segmentation 解析：缺 ports 默认 ANY，null 返回空策略")
    void segmentationParsing() {
        assertTrue(NetworkSpecParser.parseSegmentation(null).forbidden().isEmpty());

        Map<String, Object> seg = new LinkedHashMap<>();
        seg.put("forbidden", List.of(Map.of("from", "internet", "to", "database")));
        seg.put("requiredFlows", List.of(Map.of("from", "dmz", "to", "internal", "protocol", "TCP", "ports", "8080")));
        SegmentationPolicy policy = NetworkSpecParser.parseSegmentation(seg);

        assertEquals(1, policy.forbidden().size());
        assertTrue(policy.forbidden().get(0).ports().isAny());
        assertEquals(1, policy.requiredFlows().size());
        assertEquals(Protocol.TCP, policy.requiredFlows().get(0).protocol());
    }

    private static Map<String, Object> ruleMap(String ruleId, int order, String action) {
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("ruleId", ruleId);
        rule.put("order", order);
        rule.put("fromZone", "internet");
        rule.put("toZone", "dmz");
        rule.put("action", action);
        return rule;
    }
}
