package com.zifang.z.security.secret.core.domain;

import com.zifang.z.security.secret.core.engine.SecretMasker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DomainModelTest {

    @Test
    @DisplayName("掩码：前 4 + * 重复 max(4, len-8) + 后 4")
    void maskKeepsEdges() {
        assertEquals("abcd************wxyz", SecretMasker.mask("abcdefghijklmnopwxyz"));
        assertEquals("ghp_" + "*".repeat(32) + "3wX4",
                SecretMasker.mask("ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4"));
        assertEquals("Demo*****0rd!", SecretMasker.mask("DemoPassw0rd!"));
        assertEquals(40, SecretMasker.mask("ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4").length());
    }

    @Test
    @DisplayName("掩码：长度不足 8 全 *；长度 8 按公式中间补 4 个 *")
    void maskShortValues() {
        assertEquals("****", SecretMasker.mask("abcd"));
        assertEquals("*******", SecretMasker.mask("abcdefg"));
        assertEquals("abcd****efgh", SecretMasker.mask("abcdefgh"));
        assertEquals("", SecretMasker.mask(""));
        assertEquals("", SecretMasker.mask(null));
    }

    @Test
    @DisplayName("指纹：SHA-256 前 12 位 hex，稳定可复现")
    void fingerprintIsSha256Prefix12() {
        String fp = SecretMasker.fingerprint("AKIA" + "IOSFODNN7EXAMPLE");
        assertEquals(12, fp.length());
        assertTrue(fp.matches("[0-9a-f]{12}"), fp);
        assertEquals(fp, SecretMasker.fingerprint("AKIA" + "IOSFODNN7EXAMPLE"));
        assertFalse(fp.equals(SecretMasker.fingerprint("AKIA" + "IOSFODNN7EXAMPLF")));
    }

    @Test
    @DisplayName("Shannon 熵：单一字符为 0，随机串高于 4.5")
    void shannonEntropy() {
        assertEquals(0.0, SecretMasker.shannonEntropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 1e-9);
        assertEquals(1.0, SecretMasker.shannonEntropy("abab"), 1e-9);
        assertTrue(SecretMasker.shannonEntropy("k9Qm2Xr7Tz4Lp8Vw3Ns6Jh1Bc5Yd" + "0Fg2Ae4Ui7On") >= 4.5);
        assertEquals(0.0, SecretMasker.shannonEntropy(""), 1e-9);
    }

    @Test
    @DisplayName("SecretRule：结构规则与熵规则互斥校验")
    void ruleValidation() {
        SecretRule patternRule = new SecretRule("r1", "n", SecretKind.API_KEY, Severity.HIGH,
                "abc", null, null, true, List.of("example"));
        assertTrue(patternRule.patternRule());
        assertFalse(patternRule.entropyRule());

        SecretRule entropyRule = new SecretRule("r2", "n", SecretKind.GENERIC, Severity.MEDIUM,
                null, 4.5, 32, true, List.of());
        assertTrue(entropyRule.entropyRule());
        assertEquals(4.5, entropyRule.effectiveEntropyThreshold(), 1e-9);
        assertEquals(32, entropyRule.effectiveMinLength());

        assertThrows(IllegalArgumentException.class, () -> new SecretRule("r3", "n", SecretKind.GENERIC,
                Severity.MEDIUM, null, null, null, true, List.of()));
        assertThrows(IllegalArgumentException.class, () -> new SecretRule("", "n", SecretKind.GENERIC,
                Severity.MEDIUM, "x", null, null, true, List.of()));
        assertThrows(IllegalArgumentException.class, () -> new SecretRule("r4", "n", null,
                Severity.MEDIUM, "x", null, null, true, List.of()));
    }

    @Test
    @DisplayName("AllowlistPolicy：glob 路径匹配（** 任意层、* 单层、无通配符按子串）")
    void pathGlobMatching() {
        AllowlistPolicy policy = new AllowlistPolicy(
                List.of("src/test/**", "fixtures/**", "**/fixtures/**", "docs/**", "generated"),
                Set.of("abc123abc123"), List.of("(?i)example"));
        assertTrue(policy.matchPath("src/test/Fixture.java").isPresent());
        assertTrue(policy.matchPath("src/test").isEmpty());
        assertTrue(policy.matchPath("fixtures/a/b.yml").isPresent());
        assertTrue(policy.matchPath("a/b/fixtures/x.txt").isPresent());
        assertTrue(policy.matchPath("docs/README.md").isPresent());
        assertTrue(policy.matchPath("docsx/README.md").isEmpty());
        assertTrue(policy.matchPath("some/generated/file.txt").isPresent());
        assertTrue(policy.matchPath(".env").isEmpty());
        assertTrue(policy.matchPath("keys/id_rsa").isEmpty());
        assertTrue(policy.matchPath("src\\test\\Fixture.java").isPresent());
    }

    @Test
    @DisplayName("SecretFinding：blocking 口径 = 未忽略 + CONFIRMED_PATTERN + CRITICAL/HIGH")
    void findingBlocking() {
        SecretFinding base = new SecretFinding("SF-1", ".env", 2, 13, "github-pat", SecretKind.ACCESS_TOKEN,
                Severity.CRITICAL, Certainty.CONFIRMED_PATTERN, "ghp_****3wX4", "abcdef012345",
                "GITHUB_TOKEN=ghp_****3wX4", false, false, null, 0, null);
        assertTrue(base.blocking());
        assertEquals(SecretFinding.NOT_VERIFIED_NOTE, base.note());
        assertFalse(base.verified());
        assertEquals(1, base.withDuplicates(1).duplicates());

        SecretFinding entropy = new SecretFinding("SF-2", "token.txt", 1, 1, "generic-high-entropy",
                SecretKind.GENERIC, Severity.MEDIUM, Certainty.SUSPECTED_ENTROPY, "k9Qm********7On",
                "abcdef012346", "k9Qm********7On", false, false, null, 0, "结构命中，未联网验证有效性");
        assertFalse(entropy.blocking());

        SecretFinding ignored = new SecretFinding("SF-3", "deploy.sh", 3, 28, "aws-access-key-id",
                SecretKind.CLOUD_ACCESS_KEY, Severity.CRITICAL, Certainty.CONFIRMED_PATTERN,
                "AKIA****MPLE", "abcdef012347", "x", false, true, "规则占位符白名单", 0, null);
        assertFalse(ignored.blocking());
    }

    @Test
    @DisplayName("ScanSummary：枚举计数缺省补 0")
    void summaryDefaultsZero() {
        ScanSummary summary = new ScanSummary(1, 0, 0, 0, 0, Map.of(Severity.HIGH, 2), null, null);
        assertEquals(2, summary.count(Severity.HIGH));
        assertEquals(0, summary.count(Severity.CRITICAL));
        assertEquals(0, summary.count(Certainty.SUSPECTED_ENTROPY));
        assertEquals(0, summary.bySeverity().get(Severity.LOW));
    }

    @Test
    @DisplayName("ScanTarget：sourceType 缺省 FILE；path/content 必填")
    void scanTargetDefaults() {
        assertEquals(SourceType.FILE, new ScanTarget("a.txt", "x").sourceType());
        assertEquals(SourceType.ENV, new ScanTarget(".env", "x", SourceType.ENV).sourceType());
        assertThrows(IllegalArgumentException.class, () -> new ScanTarget("", "x"));
        assertThrows(IllegalArgumentException.class, () -> new ScanTarget("a", null));
        assertEquals(SourceType.CONFIG, SourceType.parse("config"));
        assertEquals(null, SourceType.parse("nope"));
    }
}
