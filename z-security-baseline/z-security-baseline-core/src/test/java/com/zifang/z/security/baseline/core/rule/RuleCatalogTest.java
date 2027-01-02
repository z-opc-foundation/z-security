package com.zifang.z.security.baseline.core.rule;

import com.zifang.z.security.baseline.core.domain.BaselineRule;
import com.zifang.z.security.baseline.core.domain.OsFamily;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 规则库尺子 —— 内置规则库的**质量闸门**。
 *
 * <p>规则库是本仓的资产，坏了会静悄悄给出错误结论，所以这里卡死几条硬指标：
 * 规则条数下限、id 唯一、每条都要有整改建议与依据、判定式可解析、
 * 三个 OS 都要有规则（不能只有 Linux）、每条规则都带 category。
 */
class RuleCatalogTest {

    @Test
    void builtinCatalogLoadsAllThreeOs() {
        List<BaselineRule> rules = RuleCatalog.loadBuiltin();

        assertTrue(rules.size() >= 25, "内置规则条数不足: " + rules.size());
        Set<OsFamily> osSet = new HashSet<>();
        rules.forEach(rule -> osSet.add(rule.os()));
        assertEquals(Set.of(OsFamily.LINUX, OsFamily.MACOS, OsFamily.WINDOWS), osSet);
    }

    @Test
    void ruleIdsAreUnique() {
        Set<String> ids = new HashSet<>();
        for (BaselineRule rule : RuleCatalog.loadBuiltin()) {
            assertTrue(ids.add(rule.id()), "规则 id 重复: " + rule.id());
        }
    }

    @Test
    void everyRuleCarriesRemediationAndReference() {
        for (BaselineRule rule : RuleCatalog.loadBuiltin()) {
            assertFalse(rule.remediation().isBlank(), "缺整改建议: " + rule.id());
            assertFalse(rule.references().isEmpty(), "缺依据条目: " + rule.id());
            assertFalse(rule.category().isBlank(), "缺分类: " + rule.id());
        }
    }

    @Test
    void everyRuleIdFollowsNamingConvention() {
        for (BaselineRule rule : RuleCatalog.loadBuiltin()) {
            assertTrue(rule.id().matches("^[A-Z]{3}-[A-Z0-9]+-\\d{3}$"),
                    "规则 id 不符合族前缀-域-序号: " + rule.id());
        }
    }

    @Test
    void duplicateIdIsRejectedAtLoadTime() {
        String yaml = """
                rules:
                  - id: DUP-001
                    title: 一条
                    os: linux
                    severity: HIGH
                    category: 加固
                    kind: COMMAND
                    target: uname
                    expect: contains:Linux
                    remediation: 整改
                    references: ["x"]
                  - id: DUP-001
                    title: 两条
                    os: linux
                    severity: HIGH
                    category: 加固
                    kind: COMMAND
                    target: uname
                    expect: contains:Linux
                    remediation: 整改
                    references: ["x"]
                """;
        List<BaselineRule> rules = RuleCatalog.parse(new java.io.ByteArrayInputStream(yaml.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertThrows(IllegalStateException.class, () -> RuleCatalog.validate(rules));
    }

    @Test
    void ruleWithoutRemediationIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> RuleCatalog.parse(new java.io.ByteArrayInputStream("""
                rules:
                  - id: X-001
                    title: 无整改建议
                    os: linux
                    severity: HIGH
                    category: 加固
                    kind: COMMAND
                    target: uname
                    expect: contains:Linux
                """.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
    }
}
