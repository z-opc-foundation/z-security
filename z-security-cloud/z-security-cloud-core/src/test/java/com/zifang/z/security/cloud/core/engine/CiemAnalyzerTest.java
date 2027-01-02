package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.AuditEntry;
import com.zifang.z.security.cloud.core.domain.CheckKind;
import com.zifang.z.security.cloud.core.domain.CheckStatus;
import com.zifang.z.security.cloud.core.domain.IamPolicy;
import com.zifang.z.security.cloud.core.domain.IamPrincipal;
import com.zifang.z.security.cloud.core.domain.PrincipalType;
import com.zifang.z.security.cloud.core.domain.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CIEM 分析器验收：*:* / 前缀通配 / 信任域 * / 长期密钥 / 未使用 vs 无记录 / 最小权限建议。
 */
class CiemAnalyzerTest {

    private final CiemAnalyzer analyzer = new CiemAnalyzer();

    private static IamPrincipal user(String id, List<IamPolicy> policies, Boolean mfa, Integer age) {
        return new IamPrincipal(id, PrincipalType.USER, mfa, age, policies, true, null, null, null);
    }

    private static AuditEntry find(CiemAnalyzer.Analysis a, String principalId, String checkId) {
        return a.entries().stream()
                .filter(e -> principalId.equals(e.resourceId()) && checkId.equals(e.checkId()))
                .findFirst().orElse(null);
    }

    @Test
    void starColonStarIsAnyAdminCritical() {
        IamPrincipal p = user("u-admin",
                List.of(new IamPolicy("admin", List.of("*:*"), List.of("*"))), true, 5);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(p), Map.of(), false);
        AuditEntry admin = find(a, "u-admin", CiemAnalyzer.ID_ANY_ADMIN);
        assertNotNull(admin);
        assertEquals(CheckStatus.FAIL, admin.status());
        assertEquals(CheckKind.ANY_ADMIN_PERMISSION, admin.kind());
        assertEquals(Severity.CRITICAL, admin.severity());
    }

    @Test
    void bareStarActionAndResourceStarAreAdminAndOverlyPermissive() {
        IamPrincipal p = user("u-star", List.of(new IamPolicy("p", List.of("*"), List.of("*"))), true, 5);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(p), Map.of(), false);
        assertEquals(CheckStatus.FAIL, find(a, "u-star", CiemAnalyzer.ID_ANY_ADMIN).status());

        IamPrincipal q = user("u-res", List.of(new IamPolicy("p", List.of("s3:GetObject"), List.of("*"))), true, 5);
        CiemAnalyzer.Analysis b = analyzer.analyze(List.of(q), Map.of(), false);
        AuditEntry overly = find(b, "u-res", CiemAnalyzer.ID_OVERLY_PERMISSIVE);
        assertEquals(CheckStatus.FAIL, overly.status(), "Resource:\"*\" 判过宽");
        assertEquals(Severity.HIGH, overly.severity());
    }

    @Test
    void prefixWildcardsAreOverlyPermissiveButNotAdmin() {
        IamPrincipal p = user("u-s3", List.of(new IamPolicy("wide",
                List.of("s3:*", "ec2:Describe*", "*:GetObject"), List.of("arn:aws:s3:::bucket/*"))), true, 5);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(p), Map.of(), false);
        assertEquals(CheckStatus.PASS, find(a, "u-s3", CiemAnalyzer.ID_ANY_ADMIN).status());
        AuditEntry overly = find(a, "u-s3", CiemAnalyzer.ID_OVERLY_PERMISSIVE);
        assertEquals(CheckStatus.FAIL, overly.status());
        assertEquals(Severity.HIGH, overly.severity());
        assertTrue(overly.evidence().contains("s3:*"), overly.evidence());
        assertTrue(overly.evidence().contains("ec2:Describe*"), overly.evidence());
        assertTrue(overly.evidence().contains("*:GetObject"), overly.evidence());
    }

    @Test
    void unparseableActionIsUnknown() {
        IamPrincipal p = user("u-bad", List.of(new IamPolicy("p", List.of("notAnAction", "::", "s3:GetObject"), List.of())), true, 5);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(p), Map.of(), false);
        boolean unknown = a.entries().stream().anyMatch(e -> "u-bad".equals(e.resourceId())
                && e.status() == CheckStatus.UNKNOWN && e.evidence().contains("无法解析"));
        assertTrue(unknown, "无法解析的动作 ⇒ UNKNOWN");
    }

    @Test
    void trustWildcardRoleFailsCritical() {
        IamPrincipal role = new IamPrincipal("role-1", PrincipalType.ROLE, null, null,
                List.of(new IamPolicy("p", List.of("sts:AssumeRole"), List.of("arn:aws:iam::1:role/x"))),
                true, "*", true, null);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(role), Map.of(), false);
        AuditEntry trust = find(a, "role-1", CiemAnalyzer.ID_TRUST_WILDCARD);
        assertEquals(CheckStatus.FAIL, trust.status());
        assertEquals(Severity.CRITICAL, trust.severity());
        assertTrue(a.riskyRoleIds().contains("role-1"));
    }

    @Test
    void rootNoMfaAndStaleAccessKey() {
        IamPrincipal root = new IamPrincipal("root", PrincipalType.ROOT, false, 120,
                List.of(), false, null, null, null);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(root), Map.of(), false);
        assertEquals(CheckStatus.FAIL, find(a, "root", CiemAnalyzer.ID_ROOT_MFA).status());
        assertEquals(Severity.CRITICAL, find(a, "root", CiemAnalyzer.ID_ROOT_MFA).severity());
        assertEquals(CheckStatus.FAIL, find(a, "root", CiemAnalyzer.ID_ACCESS_KEY_STALE).status());

        IamPrincipal fresh = new IamPrincipal("root-fresh", PrincipalType.ROOT, true, 90,
                List.of(), false, null, null, null);
        CiemAnalyzer.Analysis b = analyzer.analyze(List.of(fresh), Map.of(), false);
        assertEquals(CheckStatus.PASS, find(b, "root-fresh", CiemAnalyzer.ID_ROOT_MFA).status());
        assertEquals(CheckStatus.PASS, find(b, "root-fresh", CiemAnalyzer.ID_ACCESS_KEY_STALE).status(),
                "恰好 90 天不超阈值");
    }

    @Test
    void missingMfaAndKeyAgeAreUnknown() {
        IamPrincipal u = new IamPrincipal("u-null", PrincipalType.USER, null, null,
                List.of(new IamPolicy("p", List.of("s3:GetObject"), List.of("arn:aws:s3:::b/*"))),
                true, null, null, null);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(u), Map.of(), false);
        assertEquals(CheckStatus.UNKNOWN, find(a, "u-null", CiemAnalyzer.ID_PRINCIPAL_MFA).status());
        assertEquals(CheckStatus.UNKNOWN, find(a, "u-null", CiemAnalyzer.ID_ACCESS_KEY_STALE).status());
    }

    @Test
    void unusedPermissionsFailWhenUsageProvided() {
        IamPrincipal u = user("u-unused", List.of(new IamPolicy("p",
                List.of("s3:GetObject", "s3:PutObject", "sqs:SendMessage"),
                List.of("arn:aws:s3:::b/*"))), true, 5);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(u),
                Map.of("u-unused", List.of("s3:GetObject")), true);
        AuditEntry unused = find(a, "u-unused", CiemAnalyzer.ID_UNUSED);
        assertEquals(CheckStatus.FAIL, unused.status());
        assertEquals(CheckKind.UNUSED_PERMISSION, unused.kind());
        assertTrue(unused.evidence().contains("s3:PutObject"), unused.evidence());
        assertTrue(unused.evidence().contains("sqs:SendMessage"), unused.evidence());

        Map<String, Object> sp = a.suggestedPolicies().stream()
                .filter(m -> "u-unused".equals(m.get("principalId"))).findFirst().orElseThrow();
        assertEquals(List.of("s3:GetObject"), sp.get("suggestedActions"));
        assertEquals(List.of("s3:PutObject", "sqs:SendMessage"), sp.get("dropActions"));
    }

    @Test
    void wildcardGrantIsOverBroadWhenOnlySubsetUsedAndSuggestionsAreConcrete() {
        IamPrincipal u = user("u-wide", List.of(new IamPolicy("p",
                List.of("s3:*"), List.of("arn:aws:s3:::b/*"))), true, 5);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(u),
                Map.of("u-wide", List.of("s3:GetObject", "s3:ListBucket")), true);
        AuditEntry unused = find(a, "u-wide", CiemAnalyzer.ID_UNUSED);
        assertEquals(CheckStatus.FAIL, unused.status());
        assertTrue(unused.evidence().contains("通配过宽"), unused.evidence());
        Map<String, Object> sp = a.suggestedPolicies().stream()
                .filter(m -> "u-wide".equals(m.get("principalId"))).findFirst().orElseThrow();
        assertEquals(List.of("s3:getobject", "s3:listbucket"), sp.get("suggestedActions"),
                "建议保留实际调用到的具体动作而非通配本身");
        assertEquals(List.of("s3:*"), sp.get("dropActions"));
    }

    @Test
    void noUsageRecordIsUnassessableNotUnused() {
        IamPrincipal u = user("u-norecord", List.of(new IamPolicy("p",
                List.of("s3:GetObject", "s3:PutObject"), List.of("arn:aws:s3:::b/*"))), true, 5);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(u), Map.of(), false);
        AuditEntry unused = find(a, "u-norecord", CiemAnalyzer.ID_UNUSED);
        assertEquals(CheckStatus.UNKNOWN, unused.status(), "无调用记录 ⇒ UNKNOWN，不判未使用");
        assertEquals(1, a.unassessable().size());
        assertEquals("u-norecord", a.unassessable().get(0).get("principalId"));
        Map<String, Object> sp = a.suggestedPolicies().stream()
                .filter(m -> "u-norecord".equals(m.get("principalId"))).findFirst().orElseThrow();
        assertEquals(Boolean.FALSE, sp.get("assessable"));
        assertTrue(String.valueOf(sp.get("note")).contains("人工核对"), String.valueOf(sp.get("note")));

        // 有 usage 但未覆盖该 principal ⇒ 同样不可评估
        CiemAnalyzer.Analysis b = analyzer.analyze(List.of(u), Map.of("other", List.of("s3:GetObject")), true);
        assertEquals(CheckStatus.UNKNOWN, find(b, "u-norecord", CiemAnalyzer.ID_UNUSED).status());
    }

    @Test
    void usedOutsideGrantsIsReported() {
        IamPrincipal u = user("u-outside", List.of(new IamPolicy("p",
                List.of("s3:GetObject"), List.of("arn:aws:s3:::b/*"))), true, 5);
        CiemAnalyzer.Analysis a = analyzer.analyze(List.of(u),
                Map.of("u-outside", List.of("s3:GetObject", "ec2:RunInstances")), true);
        Map<String, Object> sp = a.suggestedPolicies().stream()
                .filter(m -> "u-outside".equals(m.get("principalId"))).findFirst().orElseThrow();
        assertEquals(List.of("ec2:runinstances"), sp.get("usedOutsideGrants"),
                "超范围的调用以小写规范形式回显");
    }
}
