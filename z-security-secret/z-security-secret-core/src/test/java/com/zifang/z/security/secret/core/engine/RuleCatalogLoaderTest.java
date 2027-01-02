package com.zifang.z.security.secret.core.engine;

import com.zifang.z.security.secret.core.domain.AllowlistPolicy;
import com.zifang.z.security.secret.core.domain.ScanTarget;
import com.zifang.z.security.secret.core.domain.SourceType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleCatalogLoaderTest {

    private static final List<String> DEFAULT_ALLOW = List.of(
            "\\$\\{[^}]*\\}", "<[^>]*>", "(?i)example", "(?i)changeme",
            "(?i)xxxx", "(?i)dummy", "(?i)fake", "(?i)REDACTED");

    @Test
    @DisplayName("内置规则库 ≥ 12 条且全部启用")
    void builtinHasAtLeastTwelveEnabledRules() {
        RuleCatalog catalog = RuleCatalog.builtin();
        assertTrue(catalog.size() >= 12, "内置规则应 ≥ 12 条，实际 " + catalog.size());
        assertEquals(catalog.size(), catalog.enabled().size());
        assertEquals(catalog.size(), catalog.list().stream().map(r -> r.ruleId()).distinct().count());
    }

    @Test
    @DisplayName("内置规则覆盖清单里的关键规则")
    void builtinContainsRequiredRules() {
        RuleCatalog catalog = RuleCatalog.builtin();
        List<String> required = List.of(
                "aws-access-key-id", "aws-secret-access-key", "github-pat", "github-fine-grained",
                "slack-token", "google-api-key", "stripe-live-key", "jwt", "pem-private-key",
                "jdbc-url-with-password", "basic-auth-in-url", "npm-token", "generic-high-entropy");
        for (String id : required) {
            assertTrue(catalog.find(id).isPresent(), "缺少规则: " + id);
        }
    }

    @Test
    @DisplayName("每条规则都带 8 条占位符 allowlistPatterns（含 ${...} / <...> / example / REDACTED）")
    void everyRuleCarriesAllowlistPatterns() {
        RuleCatalog catalog = RuleCatalog.builtin();
        for (var rule : catalog.list()) {
            for (String p : DEFAULT_ALLOW) {
                assertTrue(rule.allowlistPatterns().contains(p),
                        "规则 " + rule.ruleId() + " 缺少 allowlistPattern: " + p);
            }
        }
    }

    @Test
    @DisplayName("关键规则级别与类别符合口径")
    void ruleSeverities() {
        RuleCatalog catalog = RuleCatalog.builtin();
        assertEquals("CRITICAL", catalog.find("aws-access-key-id").orElseThrow().severity().name());
        assertEquals("CRITICAL", catalog.find("github-pat").orElseThrow().severity().name());
        assertEquals("CRITICAL", catalog.find("pem-private-key").orElseThrow().severity().name());
        assertEquals("HIGH", catalog.find("jdbc-url-with-password").orElseThrow().severity().name());
        assertEquals("CRITICAL", catalog.find("stripe-live-key").orElseThrow().severity().name());

        var entropy = catalog.find("generic-high-entropy").orElseThrow();
        assertTrue(entropy.entropyRule());
        assertEquals("GENERIC", entropy.kind().name());
        assertEquals("MEDIUM", entropy.severity().name());
        assertEquals(4.5, entropy.effectiveEntropyThreshold(), 1e-9);
        assertEquals(32, entropy.effectiveMinLength());
        assertEquals("CLOUD_ACCESS_KEY", catalog.find("aws-access-key-id").orElseThrow().kind().name());
        assertEquals("PRIVATE_KEY", catalog.find("pem-private-key").orElseThrow().kind().name());
        assertEquals("JWT", catalog.find("jwt").orElseThrow().kind().name());
        assertEquals("CONNECTION_STRING", catalog.find("jdbc-url-with-password").orElseThrow().kind().name());
    }

    @Test
    @DisplayName("内置样例目标 ≥ 7 且覆盖要求路径")
    void builtinSamples() {
        List<ScanTarget> targets = SampleTargetsLoader.builtin();
        assertTrue(targets.size() >= 7, "内置样例应 ≥ 7 个目标，实际 " + targets.size());
        List<String> paths = targets.stream().map(ScanTarget::path).toList();
        for (String must : List.of(".env", "application.yml", "deploy.sh", "docs/README.md",
                "src/test/Fixture.java", "keys/id_rsa", "token.txt")) {
            assertTrue(paths.contains(must), "样例缺少目标: " + must);
        }
        assertEquals(SourceType.ENV, targets.stream().filter(t -> t.path().equals(".env")).findFirst()
                .orElseThrow().sourceType());
        assertEquals(SourceType.CONFIG, targets.stream().filter(t -> t.path().equals("application.yml"))
                .findFirst().orElseThrow().sourceType());
        for (ScanTarget t : targets) {
            assertTrue(t.content() != null && !t.content().isBlank(), "样例正文为空: " + t.path());
        }
    }

    @Test
    @DisplayName("白名单加载：路径白名单 / 指纹白名单 / 全局占位符")
    void builtinAllowlist() {
        var policy = AllowlistPolicyLoader.builtin();
        assertTrue(policy.matchPath("src/test/Fixture.java").isPresent());
        assertTrue(policy.matchPath("docs/README.md").isPresent());
        assertTrue(policy.matchPath("fixtures/demo.env").isPresent());
        assertTrue(policy.matchPath("deploy.sh").isEmpty());
        assertTrue(policy.matchPath(".env").isEmpty());
        assertTrue(policy.placeholderPatterns().contains("(?i)example"));
        assertTrue(policy.placeholderPatterns().contains("(?i)REDACTED"));
        assertTrue(policy.fingerprintWhitelist().isEmpty());
        assertThrows(IllegalArgumentException.class, () -> new AllowlistPolicy(List.of(), Set.of(), List.of("[")));
    }

    @Test
    @DisplayName("非法规则 YAML：未知 severity / 缺 pattern 与阈值 ⇒ 报错")
    void invalidRulesRejected() {
        String badSeverity = "rules:\n  - ruleId: r1\n    name: n\n    kind: API_KEY\n    severity: URGENT\n    pattern: x\n";
        assertThrows(IllegalArgumentException.class, () -> RuleCatalogLoader.fromYaml(
                new java.io.ByteArrayInputStream(badSeverity.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
        String noMatcher = "rules:\n  - ruleId: r1\n    name: n\n    kind: API_KEY\n    severity: LOW\n";
        assertThrows(IllegalArgumentException.class, () -> RuleCatalogLoader.fromYaml(
                new java.io.ByteArrayInputStream(noMatcher.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
    }
}
