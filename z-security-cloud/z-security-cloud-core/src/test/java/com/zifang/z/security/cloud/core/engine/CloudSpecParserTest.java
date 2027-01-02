package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.Direction;
import com.zifang.z.security.cloud.core.domain.RuleAction;
import com.zifang.z.security.cloud.core.domain.SecurityGroupRule;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CloudSpecParser 验收：默认解析 / 缺字段留 null / 非法输入一律 IllegalArgumentException。
 */
class CloudSpecParserTest {

    @Test
    void parsesMinimalSnapshotWithDefaults() {
        Map<String, Object> root = Map.of(
                "provider", "aws",
                "accountId", "000000000001",
                "resources", List.of(Map.of(
                        "id", "r-1", "type", "compute", "tags", Map.of("owner", "team-a"))));
        var snapshot = CloudSpecParser.parseSnapshot(root);

        assertEquals(1, snapshot.resources().size());
        assertEquals("r-1", snapshot.resources().get(0).id());
        assertEquals(com.zifang.z.security.cloud.core.domain.CloudProvider.AWS, snapshot.provider());
        assertEquals(com.zifang.z.security.cloud.core.domain.ResourceType.COMPUTE,
                snapshot.resources().get(0).type());
        assertEquals("team-a", snapshot.resources().get(0).tags().get("owner"));
        assertFalse(snapshot.usagePresent(), "未声明 usage ⇒ usagePresent=false");
    }

    @Test
    void parsesYamlTextAndJsonLikeMapEqually() {
        String yaml = "provider: GCP\naccountId: \"222233334444\"\nresources:\n"
                + "  - id: g-1\n    type: STORAGE\n    attributes:\n      publicAcl: false\n";
        Map<String, Object> root = CloudSpecParser.loadYaml(yaml);
        var snapshot = CloudSpecParser.parseSnapshot(root);
        assertEquals("g-1", snapshot.resources().get(0).id());
        assertEquals(Boolean.FALSE, snapshot.resources().get(0).attr("publicAcl"));
    }

    @Test
    void rejectsMissingResourcesArray() {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("provider", "AWS");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> CloudSpecParser.parseSnapshot(root));
        assertTrue(e.getMessage().contains("resources"), e.getMessage());
    }

    @Test
    void rejectsNonObjectTopLevelYaml() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> CloudSpecParser.loadYaml("- just\n- a\n- list\n"));
        assertTrue(e.getMessage().contains("顶层"), e.getMessage());
    }

    @Test
    void rejectsMalformedYaml() {
        assertThrows(IllegalArgumentException.class, () -> CloudSpecParser.loadYaml("resources: [unclosed"));
    }

    @Test
    void rejectsDuplicateResourceIds() {
        Map<String, Object> root = Map.of("resources", List.of(
                Map.of("id", "dup", "type", "COMPUTE"),
                Map.of("id", "dup", "type", "STORAGE")));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> CloudSpecParser.parseSnapshot(root));
        assertTrue(e.getMessage().contains("重复"), e.getMessage());
    }

    @Test
    void rejectsMissingResourceIdAndType() {
        Map<String, Object> noId = Map.of("resources", List.of(Map.of("type", "COMPUTE")));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> CloudSpecParser.parseSnapshot(noId))
                .getMessage().contains("id"));
        Map<String, Object> noType = Map.of("resources", List.of(Map.of("id", "x")));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> CloudSpecParser.parseSnapshot(noType))
                .getMessage().contains("type"));
    }

    @Test
    void rejectsBadEnumValues() {
        Map<String, Object> badProvider = Map.of("provider", "ORACLE", "resources", List.of());
        assertThrows(IllegalArgumentException.class, () -> CloudSpecParser.parseSnapshot(badProvider));
        Map<String, Object> badType = Map.of("resources", List.of(Map.of("id", "x", "type", "WIDGET")));
        assertThrows(IllegalArgumentException.class, () -> CloudSpecParser.parseSnapshot(badType));
    }

    @Test
    void rejectsInvalidCidrAndPorts() {
        Map<String, Object> badCidr = Map.of("resources", List.of(Map.of(
                "id", "sg-1", "type", "NETWORK",
                "attributes", Map.of("kind", "SECURITY_GROUP", "ingress", List.of(
                        Map.of("protocol", "tcp", "portFrom", 22, "portTo", 22, "cidr", "999.1.1.1/0"))))));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> CloudSpecParser.parseSnapshot(badCidr));
        assertTrue(e.getMessage().contains("CIDR"), e.getMessage());

        Map<String, Object> badPort = Map.of("resources", List.of(Map.of(
                "id", "sg-2", "type", "NETWORK",
                "attributes", Map.of("kind", "SECURITY_GROUP", "ingress", List.of(
                        Map.of("protocol", "tcp", "portFrom", 22, "portTo", 70000, "cidr", "0.0.0.0/0"))))));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> CloudSpecParser.parseSnapshot(badPort))
                .getMessage().contains("越界"));

        Map<String, Object> reversed = Map.of("resources", List.of(Map.of(
                "id", "sg-3", "type", "NETWORK",
                "attributes", Map.of("kind", "SECURITY_GROUP", "ingress", List.of(
                        Map.of("protocol", "tcp", "portFrom", 443, "portTo", 80, "cidr", "0.0.0.0/0"))))));
        assertThrows(IllegalArgumentException.class, () -> CloudSpecParser.parseSnapshot(reversed));
    }

    @Test
    void parsesUsageInBothShapes() {
        Map<String, List<String>> usage = CloudSpecParser.parseUsage(Map.of(
                "p1", List.of("s3:GetObject"),
                "p2", Map.of("actions", List.of("dynamodb:Query"))));
        assertEquals(List.of("s3:GetObject"), usage.get("p1"));
        assertEquals(List.of("dynamodb:Query"), usage.get("p2"));
        assertThrows(IllegalArgumentException.class, () -> CloudSpecParser.parseUsage(List.of("x")));
    }

    @Test
    void ruleCoversAndAllPortsBoundaries() {
        SecurityGroupRule r22 = new SecurityGroupRule(Direction.INGRESS, "tcp", 22, 22, "0.0.0.0/0", RuleAction.ALLOW);
        assertTrue(r22.covers(22));
        assertFalse(r22.covers(23));
        assertTrue(r22.openToWorld());
        assertFalse(r22.allPorts());

        SecurityGroupRule all = new SecurityGroupRule(Direction.INGRESS, "tcp", 0, 65535, "0.0.0.0/0", RuleAction.ALLOW);
        assertTrue(all.allPorts());
        assertTrue(all.covers(1));
        assertTrue(all.covers(65535));
        assertTrue(all.covers(0));

        SecurityGroupRule open = new SecurityGroupRule(Direction.INGRESS, "all", -1, -1, "0.0.0.0/0", RuleAction.ALLOW);
        assertTrue(open.allPorts());
        assertTrue(open.covers(0));
    }
}
