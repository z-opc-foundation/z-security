package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.AuditEntry;
import com.zifang.z.security.cloud.core.domain.CheckKind;
import com.zifang.z.security.cloud.core.domain.CheckStatus;
import com.zifang.z.security.cloud.core.domain.CloudResource;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;
import com.zifang.z.security.cloud.core.domain.ResourceType;
import com.zifang.z.security.cloud.core.domain.Severity;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CSPM 检查器验收：三态语义（缺字段 ⇒ UNKNOWN 不判 PASS）、存储桶、安全组端口边界、Pod 安全上下文。
 */
class CspmCheckerTest {

    private final CspmChecker checker = new CspmChecker();

    private static CloudSnapshot snapshot(CloudResource... resources) {
        return new CloudSnapshot(com.zifang.z.security.cloud.core.domain.CloudProvider.AWS, "000000000000",
                null, List.of(resources), Map.of(), false, Map.of());
    }

    private static CloudResource res(String id, ResourceType type, Map<String, Object> attrs, Map<String, String> tags) {
        return new CloudResource(id, com.zifang.z.security.cloud.core.domain.CloudProvider.AWS, "000000000000",
                type, "us-east-1", id, attrs, tags);
    }

    private static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put(String.valueOf(kv[i]), kv[i + 1]);
        }
        return m;
    }

    @Test
    void ownerTagPassFailAndKind() {
        List<AuditEntry> entries = checker.check(snapshot(
                res("r-with-owner", ResourceType.COMPUTE, Map.of(), Map.of("owner", "team-a")),
                res("r-no-owner", ResourceType.COMPUTE, Map.of(), Map.of("env", "dev"))));
        AuditEntry pass = CspmChecker.find(entries, "r-with-owner", CspmChecker.ID_OWNER_TAG);
        AuditEntry fail = CspmChecker.find(entries, "r-no-owner", CspmChecker.ID_OWNER_TAG);
        assertNotNull(pass);
        assertEquals(CheckStatus.PASS, pass.status());
        assertNotNull(fail);
        assertEquals(CheckStatus.FAIL, fail.status());
        assertEquals(CheckKind.MISSING_OWNER_TAG, fail.kind());
        assertEquals(Severity.LOW, fail.severity());
    }

    @Test
    void bucketPublicAclFailsCriticalAndCompliantBucketPassesAll() {
        List<AuditEntry> entries = checker.check(snapshot(
                res("b-public", ResourceType.STORAGE, map(
                        "publicAcl", true, "publicAccessBlock", false, "encryption", false, "logEnabled", false),
                        Map.of("owner", "t")),
                res("b-clean", ResourceType.STORAGE, map(
                        "publicAcl", false, "publicAccessBlock", true, "encryption", true, "logEnabled", true),
                        Map.of("owner", "t"))));
        assertEquals(CheckStatus.FAIL, CspmChecker.find(entries, "b-public", CspmChecker.ID_BUCKET_PUBLIC).status());
        assertEquals(Severity.CRITICAL, CspmChecker.find(entries, "b-public", CspmChecker.ID_BUCKET_PUBLIC).severity());
        assertEquals(CheckStatus.FAIL, CspmChecker.find(entries, "b-public", CspmChecker.ID_BUCKET_ENCRYPTION).status());
        assertEquals(CheckStatus.FAIL, CspmChecker.find(entries, "b-public", CspmChecker.ID_BUCKET_LOGGING).status());

        for (String id : new String[]{CspmChecker.ID_BUCKET_PUBLIC, CspmChecker.ID_BUCKET_ENCRYPTION, CspmChecker.ID_BUCKET_LOGGING}) {
            assertEquals(CheckStatus.PASS, CspmChecker.find(entries, "b-clean", id).status(), id);
        }
    }

    @Test
    void bucketPublicAccessBlockFalseAloneFailsPublicCheck() {
        List<AuditEntry> entries = checker.check(snapshot(
                res("b-pab", ResourceType.STORAGE, map(
                        "publicAcl", false, "publicAccessBlock", false, "encryption", true, "logEnabled", true),
                        Map.of("owner", "t"))));
        assertEquals(CheckStatus.FAIL, CspmChecker.find(entries, "b-pab", CspmChecker.ID_BUCKET_PUBLIC).status());
    }

    @Test
    void bucketMissingFieldsAreUnknownNotPass() {
        List<AuditEntry> entries = checker.check(snapshot(
                res("b-unknown", ResourceType.STORAGE, map("publicAcl", false), Map.of("owner", "t"))));
        for (String id : new String[]{CspmChecker.ID_BUCKET_PUBLIC, CspmChecker.ID_BUCKET_ENCRYPTION, CspmChecker.ID_BUCKET_LOGGING}) {
            AuditEntry e = CspmChecker.find(entries, "b-unknown", id);
            assertEquals(CheckStatus.UNKNOWN, e.status(), id + " 缺字段 ⇒ UNKNOWN");
            assertFalse(e.toFinding() != null, "UNKNOWN 不产出 finding");
        }
    }

    @Test
    void securityGroupWorldAdminPortAndAllPortsAreCritical() {
        CloudResource sg = res("sg-open", ResourceType.NETWORK, map(
                "kind", "SECURITY_GROUP",
                "ingress", List.of(
                        map("protocol", "tcp", "portFrom", 22, "portTo", 22, "cidr", "0.0.0.0/0"),
                        map("protocol", "tcp", "portFrom", 0, "portTo", 65535, "cidr", "0.0.0.0/0"))),
                Map.of("owner", "t"));
        List<AuditEntry> entries = checker.check(snapshot(sg));
        assertEquals(CheckStatus.FAIL, CspmChecker.find(entries, "sg-open", CspmChecker.ID_SG_ADMIN_PORT).status());
        assertEquals(Severity.CRITICAL, CspmChecker.find(entries, "sg-open", CspmChecker.ID_SG_ADMIN_PORT).severity());
        assertEquals(CheckStatus.FAIL, CspmChecker.find(entries, "sg-open", CspmChecker.ID_SG_ALL_PORTS).status());
        assertEquals(CheckStatus.FAIL, CspmChecker.find(entries, "sg-open", CspmChecker.ID_SG_OPEN_WORLD).status());
        String evidence = CspmChecker.find(entries, "sg-open", CspmChecker.ID_SG_ADMIN_PORT).evidence();
        assertTrue(evidence.contains("22"), evidence);
    }

    @Test
    void securityGroupHttpsOnlyIsInfoNotCritical() {
        CloudResource sg = res("sg-https", ResourceType.NETWORK, map(
                "kind", "SECURITY_GROUP",
                "ingress", List.of(map("protocol", "tcp", "portFrom", 443, "portTo", 443, "cidr", "0.0.0.0/0"))),
                Map.of("owner", "t"));
        List<AuditEntry> entries = checker.check(snapshot(sg));
        assertEquals(CheckStatus.PASS, CspmChecker.find(entries, "sg-https", CspmChecker.ID_SG_ADMIN_PORT).status());
        assertEquals(CheckStatus.PASS, CspmChecker.find(entries, "sg-https", CspmChecker.ID_SG_ALL_PORTS).status());
        AuditEntry world = CspmChecker.find(entries, "sg-https", CspmChecker.ID_SG_OPEN_WORLD);
        assertEquals(CheckStatus.FAIL, world.status());
        assertEquals(Severity.INFO, world.severity(), "80/443 按声明记 INFO");
    }

    @Test
    void securityGroupNonAdminNonWebPortIsLow() {
        CloudResource sg = res("sg-8080", ResourceType.NETWORK, map(
                "kind", "SECURITY_GROUP",
                "ingress", List.of(map("protocol", "tcp", "portFrom", 8080, "portTo", 8080, "cidr", "0.0.0.0/0"))),
                Map.of("owner", "t"));
        List<AuditEntry> entries = checker.check(snapshot(sg));
        assertEquals(CheckStatus.PASS, CspmChecker.find(entries, "sg-8080", CspmChecker.ID_SG_ADMIN_PORT).status());
        AuditEntry world = CspmChecker.find(entries, "sg-8080", CspmChecker.ID_SG_OPEN_WORLD);
        assertEquals(Severity.LOW, world.severity(), "非管理非 Web 端口 ⇒ LOW");
    }

    @Test
    void securityGroupDenyRuleOrRestrictedCidrDoesNotExpose() {
        CloudResource sg = res("sg-safe", ResourceType.NETWORK, map(
                "kind", "SECURITY_GROUP",
                "ingress", List.of(
                        map("protocol", "tcp", "portFrom", 22, "portTo", 22, "cidr", "0.0.0.0/0", "action", "DENY"),
                        map("protocol", "tcp", "portFrom", 3306, "portTo", 3306, "cidr", "10.0.0.0/8", "action", "ALLOW"))),
                Map.of("owner", "t"));
        List<AuditEntry> entries = checker.check(snapshot(sg));
        assertEquals(CheckStatus.PASS, CspmChecker.find(entries, "sg-safe", CspmChecker.ID_SG_ADMIN_PORT).status());
        assertEquals(CheckStatus.PASS, CspmChecker.find(entries, "sg-safe", CspmChecker.ID_SG_OPEN_WORLD).status());
    }

    @Test
    void securityGroupMissingIngressIsUnknown() {
        CloudResource sg = res("sg-nodata", ResourceType.NETWORK, map("kind", "SECURITY_GROUP"), Map.of("owner", "t"));
        List<AuditEntry> entries = checker.check(snapshot(sg));
        for (String id : new String[]{CspmChecker.ID_SG_ADMIN_PORT, CspmChecker.ID_SG_ALL_PORTS, CspmChecker.ID_SG_OPEN_WORLD}) {
            assertEquals(CheckStatus.UNKNOWN, CspmChecker.find(entries, "sg-nodata", id).status(), id);
        }
    }

    @Test
    void podPrivilegedHostNamespaceLatestAndHighendFails() {
        CloudResource pod = res("pod-bad", ResourceType.POD, map(
                "privileged", true, "runAsNonRoot", false, "hostNetwork", true, "hostPid", true,
                "allowPrivilegeEscalation", true, "image", "repo/app:latest", "resourceLimits", null),
                Map.of("owner", "t"));
        List<AuditEntry> entries = checker.check(snapshot(pod));
        for (String id : new String[]{CspmChecker.ID_POD_PRIVILEGED, CspmChecker.ID_POD_HOST_NS,
                CspmChecker.ID_POD_PRIV_ESC, CspmChecker.ID_POD_LATEST, CspmChecker.ID_POD_LIMITS, CspmChecker.ID_POD_ROOT}) {
            assertEquals(CheckStatus.FAIL, CspmChecker.find(entries, "pod-bad", id).status(), id);
        }
        assertEquals(Severity.CRITICAL, CspmChecker.find(entries, "pod-bad", CspmChecker.ID_POD_PRIVILEGED).severity());
        assertEquals(Severity.HIGH, CspmChecker.find(entries, "pod-bad", CspmChecker.ID_POD_HOST_NS).severity());
        assertEquals(Severity.MEDIUM, CspmChecker.find(entries, "pod-bad", CspmChecker.ID_POD_LATEST).severity());
    }

    @Test
    void podNoTagCountsAsLatestAndFixedTagPasses() {
        CloudResource untagged = res("pod-notag", ResourceType.POD, map(
                "privileged", false, "runAsNonRoot", true, "hostNetwork", false, "hostPid", false,
                "allowPrivilegeEscalation", false, "image", "registry.example.internal/app",
                "resourceLimits", Map.of("cpu", "100m")), Map.of("owner", "t"));
        List<AuditEntry> entries = checker.check(snapshot(untagged));
        assertEquals(CheckStatus.FAIL, CspmChecker.find(entries, "pod-notag", CspmChecker.ID_POD_LATEST).status(),
                "无 tag 等同 :latest");
        assertEquals(CheckStatus.PASS, CspmChecker.find(entries, "pod-notag", CspmChecker.ID_POD_PRIVILEGED).status());
        assertEquals(CheckStatus.PASS, CspmChecker.find(entries, "pod-notag", CspmChecker.ID_POD_LIMITS).status());
    }

    @Test
    void podMissingSecurityContextIsUnknown() {
        CloudResource pod = res("pod-unknown", ResourceType.POD, map("image", "repo/app:1.0.0"), Map.of("owner", "t"));
        List<AuditEntry> entries = checker.check(snapshot(pod));
        for (String id : new String[]{CspmChecker.ID_POD_PRIVILEGED, CspmChecker.ID_POD_HOST_NS,
                CspmChecker.ID_POD_PRIV_ESC, CspmChecker.ID_POD_LIMITS, CspmChecker.ID_POD_ROOT}) {
            assertEquals(CheckStatus.UNKNOWN, CspmChecker.find(entries, "pod-unknown", id).status(),
                    id + " 缺字段 ⇒ UNKNOWN（不判合规）");
        }
        assertEquals(CheckStatus.PASS, CspmChecker.find(entries, "pod-unknown", CspmChecker.ID_POD_LATEST).status());
    }

    @Test
    void podCompliantPassesEverything() {
        CloudResource pod = res("pod-ok", ResourceType.POD, map(
                "privileged", false, "runAsNonRoot", true, "hostNetwork", false, "hostPid", false,
                "allowPrivilegeEscalation", false, "image", "registry.example.internal/api:1.4.2",
                "resourceLimits", Map.of("cpu", "500m", "memory", "512Mi")), Map.of("owner", "t"));
        List<AuditEntry> entries = checker.check(snapshot(pod));
        for (AuditEntry e : entries) {
            assertEquals(CheckStatus.PASS, e.status(), e.checkId());
        }
    }
}
