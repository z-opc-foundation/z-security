package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.CloudProvider;
import com.zifang.z.security.cloud.core.domain.CloudResource;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;
import com.zifang.z.security.cloud.core.domain.ExposurePath;
import com.zifang.z.security.cloud.core.domain.ResourceType;
import com.zifang.z.security.cloud.core.domain.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ExposureAnalyzer 验收：只基于快照推演，路径恒为 inferred=true；分级按端口敏感度。
 */
class ExposureAnalyzerTest {

    private final ExposureAnalyzer analyzer = new ExposureAnalyzer();

    private static CloudSnapshot snapshot(CloudResource... resources) {
        return new CloudSnapshot(CloudProvider.AWS, "000000000000", null, List.of(resources), Map.of(), false, Map.of());
    }

    private static CloudResource res(String id, ResourceType type, Map<String, Object> attrs) {
        return new CloudResource(id, CloudProvider.AWS, "000000000000", type, "us-east-1", id, attrs, Map.of("owner", "t"));
    }

    @Test
    void adminPortExposureToAttachedResourceIsCriticalAndInferred() {
        CloudResource sg = res("sg-1", ResourceType.NETWORK, Map.of(
                "kind", "SECURITY_GROUP",
                "attachedTo", List.of("ec2-1"),
                "ingress", List.of(Map.of("protocol", "tcp", "portFrom", 22, "portTo", 22, "cidr", "0.0.0.0/0"))));
        CloudResource ec2 = res("ec2-1", ResourceType.COMPUTE, Map.of());
        List<ExposurePath> paths = analyzer.analyze(snapshot(sg, ec2), Set.of());

        assertEquals(1, paths.size());
        ExposurePath p = paths.get(0);
        assertEquals("internet", p.source());
        assertEquals("ec2-1", p.targetResourceId());
        assertEquals(Severity.CRITICAL, p.severity());
        assertEquals("internet-exposure", p.kind());
        assertTrue(p.inferred());
        assertTrue(p.hops().get(0).startsWith("internet"));
        assertTrue(p.hops().get(p.hops().size() - 1).contains("ec2-1"));
        assertTrue(p.exposedPorts().contains("tcp/22"), p.exposedPorts().toString());
    }

    @Test
    void httpsOnlyIsInfoAndRestrictedCidrProducesNoPath() {
        CloudResource https = res("sg-https", ResourceType.NETWORK, Map.of(
                "kind", "SECURITY_GROUP",
                "attachedTo", List.of("ec2-web"),
                "ingress", List.of(Map.of("protocol", "tcp", "portFrom", 443, "portTo", 443, "cidr", "0.0.0.0/0"))));
        CloudResource internalOnly = res("sg-int", ResourceType.NETWORK, Map.of(
                "kind", "SECURITY_GROUP",
                "attachedTo", List.of("db-1"),
                "ingress", List.of(Map.of("protocol", "tcp", "portFrom", 5432, "portTo", 5432, "cidr", "10.0.0.0/8"))));
        List<ExposurePath> paths = analyzer.analyze(snapshot(https, internalOnly), Set.of());
        assertEquals(1, paths.size());
        assertEquals("ec2-web", paths.get(0).targetResourceId());
        assertEquals(Severity.INFO, paths.get(0).severity());
    }

    @Test
    void missingIngressIsSkippedNotFabricated() {
        CloudResource sg = res("sg-empty", ResourceType.NETWORK, Map.of("kind", "SECURITY_GROUP"));
        assertTrue(analyzer.analyze(snapshot(sg), Set.of()).isEmpty(),
                "缺 ingress ⇒ CSPM 记 UNKNOWN，不在此臆造暴露路径");
    }

    @Test
    void riskyRoleAttachedExtendsToPrivilegeEscalationPath() {
        CloudResource sg = res("sg-1", ResourceType.NETWORK, Map.of(
                "kind", "SECURITY_GROUP",
                "ingress", List.of(Map.of("protocol", "tcp", "portFrom", 22, "portTo", 22, "cidr", "0.0.0.0/0"))));
        CloudResource ec2 = res("ec2-1", ResourceType.COMPUTE, Map.of("roleId", "role-ops", "securityGroups", List.of("sg-1")));
        List<ExposurePath> paths = analyzer.analyze(snapshot(sg, ec2), Set.of("role-ops"));
        assertEquals(2, paths.size());
        ExposurePath top = paths.get(0);
        assertEquals("privilege-escalation", top.kind());
        assertEquals("ec2-1", top.targetResourceId());
        assertTrue(top.riskScore() > paths.get(1).riskScore(), "提权路径分数更高");
        assertTrue(top.hops().get(top.hops().size() - 1).contains("role-ops"));
        assertTrue(top.inferred());
    }

    @Test
    void reverseMountViaResourceSecurityGroupsAlsoWorks() {
        CloudResource sg = res("sg-2", ResourceType.NETWORK, Map.of(
                "kind", "SECURITY_GROUP",
                "ingress", List.of(Map.of("protocol", "tcp", "portFrom", 6379, "portTo", 6379, "cidr", "0.0.0.0/0"))));
        CloudResource db = res("db-redis", ResourceType.DATABASE, Map.of("securityGroups", List.of("sg-2")));
        List<ExposurePath> paths = analyzer.analyze(snapshot(sg, db), Set.of());
        assertEquals(1, paths.size());
        assertEquals("db-redis", paths.get(0).targetResourceId());
        assertEquals(Severity.CRITICAL, paths.get(0).severity());
        assertFalse(paths.get(0).hops().isEmpty());
    }
}
