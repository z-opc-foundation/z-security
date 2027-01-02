package com.zifang.z.security.secret.core.engine;

import com.zifang.z.security.secret.core.domain.AllowlistPolicy;
import com.zifang.z.security.secret.core.domain.Certainty;
import com.zifang.z.security.secret.core.domain.GateVerdict;
import com.zifang.z.security.secret.core.domain.ScanReport;
import com.zifang.z.security.secret.core.domain.ScanSummary;
import com.zifang.z.security.secret.core.domain.ScanTarget;
import com.zifang.z.security.secret.core.domain.SecretFinding;
import com.zifang.z.security.secret.core.domain.SecretKind;
import com.zifang.z.security.secret.core.domain.SecretRule;
import com.zifang.z.security.secret.core.domain.Severity;
import com.zifang.z.security.secret.core.domain.SourceType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecretScanEngineTest {

    private final SecretScanEngine engine = new SecretScanEngine();

    private static SecretRule patternRule(String id, SecretKind kind, Severity sev, String pattern) {
        return new SecretRule(id, id, kind, sev, pattern, null, null, true,
                List.of("\\$\\{[^}]*\\}", "(?i)example", "(?i)fake", "(?i)REDACTED"));
    }

    private static SecretRule entropyRule(String id, Severity declared) {
        return new SecretRule(id, id, SecretKind.GENERIC, declared, null, 4.5, 32, true, List.of());
    }

    @Test
    @DisplayName("结构命中：掩码 + 指纹 + 行号列号 + 固定文案 verified=false")
    void patternHitIsMaskedAndNeverRaw() {
        String raw = "ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4";
        SecretRule rule = patternRule("github-pat", SecretKind.ACCESS_TOKEN, Severity.CRITICAL,
                "\\bghp_[A-Za-z0-9]{36}\\b");
        ScanTarget target = new ScanTarget(".env", "APP_ENV=staging\nGITHUB_TOKEN=" + raw + "\n", SourceType.ENV);

        ScanReport report = engine.scan(List.of(target), List.of(rule), AllowlistPolicy.empty());

        assertEquals(GateVerdict.FAIL, report.gateVerdict());
        assertEquals(1, report.findings().size());
        SecretFinding f = report.findings().get(0);
        assertEquals(".env", f.path());
        assertEquals(2, f.line());
        assertEquals("GITHUB_TOKEN=".length() + 1, f.column());
        assertEquals("github-pat", f.ruleId());
        assertEquals(SecretKind.ACCESS_TOKEN, f.kind());
        assertEquals(Severity.CRITICAL, f.severity());
        assertEquals(Certainty.CONFIRMED_PATTERN, f.certainty());
        assertFalse(f.verified());
        assertFalse(f.ignored());
        assertNull(f.ignoreReason());
        assertEquals(SecretFinding.NOT_VERIFIED_NOTE, f.note());
        assertEquals("ghp_" + "*".repeat(32) + "3wX4", f.maskedValue());
        assertEquals(SecretMasker.fingerprint(raw), f.fingerprint());
        assertEquals(12, f.fingerprint().length());
        assertEquals("GITHUB_TOKEN=" + f.maskedValue(), f.contextMasked());

        // 报告任何字段都不含原文
        for (SecretFinding x : report.findings()) {
            assertFalse(x.maskedValue().contains(raw));
            assertFalse(x.contextMasked().contains(raw));
            assertFalse(x.fingerprint().contains(raw));
        }
        // 传入的 target 不被改写
        assertEquals("GITHUB_TOKEN=" + raw, target.content().split("\n")[1]);
    }

    @Test
    @DisplayName("捕获组 1 是凭据值：连接串只掩码密码段")
    void captureGroupIsSecretValue() {
        SecretRule jdbc = patternRule("jdbc-url-with-password", SecretKind.CONNECTION_STRING, Severity.HIGH,
                "(?i)(?:jdbc|mysql)://[^:\\s]+:([^@\\s]+)@");
        ScanTarget target = new ScanTarget("application.yml",
                "url: jdbc:mysql://app:DemoPassw0rd!@db.internal:3306/appdb\n");
        ScanReport report = engine.scan(List.of(target), List.of(jdbc), AllowlistPolicy.empty());
        SecretFinding f = report.findings().get(0);
        assertEquals("Demo*****0rd!", f.maskedValue());
        assertEquals("url: jdbc:mysql://app:Demo*****0rd!@db.internal:3306/appdb", f.contextMasked());
        assertEquals(GateVerdict.FAIL, report.gateVerdict());
    }

    @Test
    @DisplayName("跨度去重：重叠区段只留最左最长；同起点留最长")
    void spansDedupeLeftmostLongest() {
        SecretRule a = patternRule("a", SecretKind.API_KEY, Severity.LOW, "abcd[0-9]+");
        SecretRule b = patternRule("b", SecretKind.API_KEY, Severity.LOW, "[0-9]+efgh");
        SecretRule shortOne = patternRule("short", SecretKind.API_KEY, Severity.LOW, "abc");
        SecretRule longOne = patternRule("long", SecretKind.API_KEY, Severity.LOW, "abcdefgh");
        ScanTarget t = new ScanTarget("x.txt", "abcd1234efgh\nabcdefgh");
        ScanReport report = engine.scan(List.of(t), List.of(a, b, shortOne, longOne), AllowlistPolicy.empty());
        assertEquals(2, report.findings().size());
        SecretFinding line1 = report.findings().get(0);
        assertEquals(1, line1.line());
        assertEquals("a", line1.ruleId());
        assertEquals("abcd****1234", line1.maskedValue());
        assertEquals("abcd****1234efgh", line1.contextMasked());
        SecretFinding line2 = report.findings().get(1);
        assertEquals(2, line2.line());
        assertEquals("long", line2.ruleId());
    }

    @Test
    @DisplayName("同跨度：结构命中优先于熵可疑（不混报）")
    void patternBeatsEntropyOnSameSpan() {
        // 40 位高熵 token 同时被结构规则匹配
        String token = "AB3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7c1Q2w";
        SecretRule pattern = patternRule("pat", SecretKind.ACCESS_TOKEN, Severity.HIGH, "\\b[A-Za-z0-9]{40}\\b");
        SecretRule entropy = entropyRule("ent", Severity.MEDIUM);
        ScanReport report = engine.scan(List.of(new ScanTarget("t.txt", token)),
                List.of(entropy, pattern), AllowlistPolicy.empty());
        assertEquals(1, report.findings().size());
        SecretFinding f = report.findings().get(0);
        assertEquals("pat", f.ruleId());
        assertEquals(Certainty.CONFIRMED_PATTERN, f.certainty());
        assertEquals(Severity.HIGH, f.severity());
        assertEquals(GateVerdict.FAIL, report.gateVerdict());
    }

    @Test
    @DisplayName("熵规则：高熵 token ⇒ SUSPECTED_ENTROPY；severity 强制封顶 MEDIUM；单独只判 REVIEW")
    void entropyOnlyIsReviewNeverFail() {
        String token = "k9Qm2Xr7Tz4Lp8Vw3Ns6Jh1Bc5Yd" + "0Fg2Ae4Ui7On"; // 40 位假串
        assertTrue(SecretMasker.shannonEntropy(token) >= 4.5);
        // 规则声明成 CRITICAL 也必须被降为 MEDIUM
        SecretRule entropy = entropyRule("generic-high-entropy", Severity.CRITICAL);
        ScanReport report = engine.scan(List.of(new ScanTarget("token.txt", token)),
                List.of(entropy), AllowlistPolicy.empty());
        assertEquals(1, report.findings().size());
        SecretFinding f = report.findings().get(0);
        assertEquals(Certainty.SUSPECTED_ENTROPY, f.certainty());
        assertEquals(Severity.MEDIUM, f.severity());
        assertEquals(SecretKind.GENERIC, f.kind());
        assertFalse(f.blocking());
        assertEquals(1, report.summary().count(Certainty.SUSPECTED_ENTROPY));
        assertEquals(0, report.summary().count(Certainty.CONFIRMED_PATTERN));
        assertEquals(GateVerdict.REVIEW, report.gateVerdict());
    }

    @Test
    @DisplayName("熵规则：低熵长串 / 长度不足 minLength 不命中")
    void entropyThresholdAndMinLength() {
        SecretRule entropy = entropyRule("generic-high-entropy", Severity.MEDIUM);
        String lowEntropy = "a".repeat(40);
        String tooShortHighEntropy = "k9Qm2Xr7Tz4Lp8Vw3Ns6Jh1Bc5Yd0"; // 31 位 < 32
        ScanReport report = engine.scan(
                List.of(new ScanTarget("a.txt", lowEntropy + "\n" + tooShortHighEntropy)),
                List.of(entropy), AllowlistPolicy.empty());
        assertEquals(0, report.findings().size());
        assertEquals(GateVerdict.PASS, report.gateVerdict());
    }

    @Test
    @DisplayName("准入闸：CONFIRMED 但仅 MEDIUM ⇒ REVIEW；无命中 ⇒ PASS")
    void gateVerdicts() {
        SecretRule medium = patternRule("medium-rule", SecretKind.API_KEY, Severity.MEDIUM, "med_[a-z]{8}");
        ScanReport review = engine.scan(List.of(new ScanTarget("a.txt", "token=med_abcdefgh")),
                List.of(medium), AllowlistPolicy.empty());
        assertEquals(1, review.findings().size());
        assertEquals(Certainty.CONFIRMED_PATTERN, review.findings().get(0).certainty());
        assertEquals(GateVerdict.REVIEW, review.gateVerdict());

        ScanReport pass = engine.scan(List.of(new ScanTarget("a.txt", "hello world")),
                List.of(medium), AllowlistPolicy.empty());
        assertEquals(0, pass.findings().size());
        assertEquals(GateVerdict.PASS, pass.gateVerdict());
    }

    @Test
    @DisplayName("白名单顺序：路径白名单 > 值占位符 / 规则 allowlistPatterns > fingerprint 白名单；命中仍列出")
    void allowlistPrecedenceAndStillListed() {
        String raw = "ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4";
        String fp = SecretMasker.fingerprint(raw);
        SecretRule githubRule = patternRule("github-pat", SecretKind.ACCESS_TOKEN, Severity.CRITICAL,
                "\\bghp_[A-Za-z0-9]{36}\\b");
        SecretRule demoRule = new SecretRule("demo-rule", "n", SecretKind.API_KEY, Severity.CRITICAL,
                "tok_[A-Za-z0-9]{12}", null, null, true, List.of("(?i)demo"));
        SecretRule noAllow = new SecretRule("plain-rule", "n", SecretKind.API_KEY, Severity.CRITICAL,
                "tok_[A-Za-z0-9]{12}", null, null, true, List.of());

        // 1) 路径白名单最优先（同时命中指纹白名单也只报路径原因）
        AllowlistPolicy pathAndFp = new AllowlistPolicy(List.of("src/test/**"), Set.of(fp), List.of("(?i)fake"));
        ScanReport r1 = engine.scan(List.of(new ScanTarget("src/test/A.txt", raw)),
                List.of(githubRule), pathAndFp);
        SecretFinding f1 = r1.findings().get(0);
        assertTrue(f1.ignored());
        assertEquals("路径白名单: src/test/**", f1.ignoreReason());
        assertEquals(GateVerdict.PASS, r1.gateVerdict());
        assertEquals(1, r1.ignoredFindings().size());

        // 2) 规则 allowlistPatterns（值里含 demo）⇒ 忽略，优先于指纹白名单
        AllowlistPolicy fpForDemo = new AllowlistPolicy(List.of(), Set.of(SecretMasker.fingerprint("tok_demo12345678")),
                List.of("(?i)fake"));
        ScanReport r2 = engine.scan(List.of(new ScanTarget("src/main/A.txt", "token=tok_demo12345678")),
                List.of(demoRule), fpForDemo);
        SecretFinding f2 = r2.findings().get(0);
        assertTrue(f2.ignored());
        assertTrue(f2.ignoreReason().startsWith("规则占位符白名单"), f2.ignoreReason());

        // 3) 全局占位符（规则未声明 allowlist，值里含 fake）
        AllowlistPolicy globalOnly = new AllowlistPolicy(List.of(), Set.of(), List.of("(?i)fake"));
        ScanReport r3 = engine.scan(List.of(new ScanTarget("config.yml", "token=tok_fake12345678")),
                List.of(noAllow), globalOnly);
        SecretFinding f3 = r3.findings().get(0);
        assertTrue(f3.ignored());
        assertTrue(f3.ignoreReason().startsWith("全局占位符白名单"), f3.ignoreReason());

        // 4) fingerprint 白名单最后兜底
        AllowlistPolicy fpOnly = new AllowlistPolicy(List.of(), Set.of(fp), List.of());
        ScanReport r4 = engine.scan(List.of(new ScanTarget("real/.env", raw)),
                List.of(githubRule), fpOnly);
        SecretFinding f4 = r4.findings().get(0);
        assertTrue(f4.ignored());
        assertEquals("指纹白名单: " + fp, f4.ignoreReason());
        assertNotNull(f4.ignoreReason());
        assertEquals(GateVerdict.PASS, r4.gateVerdict());
        assertEquals(1, r4.findings().size(), "已忽略项仍保留在全量清单里（不静默丢）");
        assertEquals(1, r4.summary().ignored());
        assertEquals(0, r4.summary().activeFindings());

        // 5) 未命中任何白名单 ⇒ 活跃并 FAIL
        ScanReport r5 = engine.scan(List.of(new ScanTarget("real/.env", raw)),
                List.of(githubRule), AllowlistPolicy.empty());
        assertFalse(r5.findings().get(0).ignored());
        assertEquals(GateVerdict.FAIL, r5.gateVerdict());
    }

    @Test
    @DisplayName("同文件同 fingerprint 只报一条并累计 duplicates；跨文件各报一条")
    void dedupeSameFileSameFingerprint() {
        String raw = "ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4";
        SecretRule rule = patternRule("github-pat", SecretKind.ACCESS_TOKEN, Severity.CRITICAL,
                "\\bghp_[A-Za-z0-9]{36}\\b");
        ScanTarget env = new ScanTarget(".env", "A=" + raw + "\nB=" + raw + "\nC=" + raw + "\n");
        ScanTarget other = new ScanTarget("other.txt", "X=" + raw + "\n");

        ScanReport report = engine.scan(List.of(env, other), List.of(rule), AllowlistPolicy.empty());
        assertEquals(2, report.findings().size());
        SecretFinding first = report.findings().stream().filter(f -> f.path().equals(".env")).findFirst().orElseThrow();
        assertEquals(2, first.duplicates());
        assertEquals(1, first.line());
        assertEquals(0, report.findings().stream().filter(f -> f.path().equals("other.txt"))
                .findFirst().orElseThrow().duplicates());
        assertNotNull(report.findings().stream().filter(f -> f.path().equals(".env")).findFirst().orElseThrow());
        assertEquals(2, report.summary().files());
        assertEquals(2, report.summary().findings());
        assertEquals(2, report.summary().duplicates());
        assertEquals(2, report.summary().count(Severity.CRITICAL));
    }

    @Test
    @DisplayName("contextMasked：同一行多命中区段都替换为掩码")
    void contextMasksAllHitsOnLine() {
        SecretRule rule = patternRule("two", SecretKind.API_KEY, Severity.HIGH, "k_[a-z]{8}");
        ScanTarget t = new ScanTarget("a.txt", "a=k_abcdefgh b=k_ijklmnop c=tail");
        ScanReport report = engine.scan(List.of(t), List.of(rule), AllowlistPolicy.empty());
        assertEquals(2, report.findings().size());
        SecretFinding f1 = report.findings().get(0);
        SecretFinding f2 = report.findings().get(1);
        assertEquals("k_ab****efgh", f1.maskedValue());
        assertEquals("k_ij****mnop", f2.maskedValue());
        assertEquals("a=k_ab****efgh b=k_ij****mnop c=tail", f1.contextMasked());
        assertEquals("a=k_ab****efgh b=k_ij****mnop c=tail", f2.contextMasked());
        assertEquals(3, f1.column());
        assertEquals(16, f2.column());
    }

    @Test
    @DisplayName("disabled 规则不参与扫描")
    void disabledRuleSkipped() {
        SecretRule disabled = patternRule("off", SecretKind.API_KEY, Severity.CRITICAL, "TOKEN_[0-9]{8}")
                .withEnabled(false);
        ScanReport report = engine.scan(List.of(new ScanTarget("a.txt", "TOKEN_12345678")),
                List.of(disabled), AllowlistPolicy.empty());
        assertEquals(0, report.findings().size());
        assertEquals(GateVerdict.PASS, report.gateVerdict());
    }

    @Test
    @DisplayName("内置样例全链路：FAIL + 阻断项 + 已忽略清单（占位符夹具 / docs 占位符）+ 熵可疑待复核")
    void builtinSampleEndToEnd() {
        RuleCatalog catalog = RuleCatalog.builtin();
        AllowlistPolicy policy = AllowlistPolicyLoader.builtin();
        List<ScanTarget> samples = SampleTargetsLoader.builtin();

        ScanReport report = engine.scan(samples, catalog.list(), policy);

        assertEquals(GateVerdict.FAIL, report.gateVerdict());
        List<SecretFinding> blocking = report.blockingFindings();
        assertTrue(blocking.stream().anyMatch(f -> f.ruleId().equals("github-pat")
                && f.path().equals(".env") && f.severity() == Severity.CRITICAL));
        assertTrue(blocking.stream().anyMatch(f -> f.ruleId().equals("pem-private-key")
                && f.path().equals("keys/id_rsa")));
        assertTrue(blocking.stream().anyMatch(f -> f.ruleId().equals("jdbc-url-with-password")
                && f.path().equals("application.yml") && f.severity() == Severity.HIGH));
        // 熵可疑不能进阻断项
        assertTrue(blocking.stream().allMatch(f -> f.certainty() == Certainty.CONFIRMED_PATTERN));
        assertTrue(blocking.stream().allMatch(f -> f.severity() == Severity.CRITICAL
                || f.severity() == Severity.HIGH));

        List<SecretFinding> ignored = report.ignoredFindings();
        assertTrue(ignored.stream().anyMatch(f -> f.path().equals("src/test/Fixture.java")
                && f.ignoreReason() != null && f.ignoreReason().startsWith("路径白名单")));
        assertTrue(ignored.stream().anyMatch(f -> f.path().equals("docs/README.md")
                && f.ignoreReason() != null && f.ignoreReason().startsWith("路径白名单")));
        assertTrue(ignored.stream().anyMatch(f -> f.path().equals("deploy.sh")
                && f.ruleId().equals("aws-access-key-id")
                && f.ignoreReason() != null && f.ignoreReason().contains("example")));
        assertTrue(ignored.stream().anyMatch(f -> f.path().equals(".env")
                && f.ruleId().equals("aws-access-key-id")));

        List<SecretFinding> review = report.reviewFindings();
        assertTrue(review.stream().anyMatch(f -> f.path().equals("token.txt")
                && f.certainty() == Certainty.SUSPECTED_ENTROPY));
        assertTrue(review.stream().allMatch(f -> f.severity() != Severity.CRITICAL
                && f.severity() != Severity.HIGH));

        ScanSummary summary = report.summary();
        assertEquals(samples.size(), summary.files());
        assertEquals(report.findings().size(), summary.findings());
        assertEquals(report.activeFindings().size(), summary.activeFindings());
        assertEquals(ignored.size(), summary.ignored());
        assertTrue(summary.count(Severity.CRITICAL) >= 2);
        assertTrue(summary.count(Severity.HIGH) >= 2);
        assertTrue(summary.count(Certainty.SUSPECTED_ENTROPY) >= 1);

        // 所有命中：verified=false、文案固定
        for (SecretFinding f : report.findings()) {
            assertFalse(f.verified());
            assertEquals("结构命中，未联网验证有效性", f.note());
        }
        // 样例中的原始凭据值绝不出现在任何 finding 字段里
        List<String> rawValues = List.of(
                "ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4",
                "AKIA" + "IOSFODNN7EXAMPLE",
                "DemoPassw0rd!",
                "k9Qm2Xr7Tz4Lp8Vw3Ns6Jh1Bc5Yd" + "0Fg2Ae4Ui7On",
                "${DB_PASSWORD}");
        for (SecretFinding f : report.findings()) {
            String joined = String.join("|", f.path(), f.maskedValue(), f.contextMasked(), f.fingerprint(),
                    String.valueOf(f.ignoreReason()), f.note());
            for (String raw : rawValues) {
                assertFalse(joined.contains(raw), "finding 泄漏了原文 " + raw + " --> " + joined);
            }
        }
    }
}
