package com.zifang.z.security.supplychain.core.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.supplychain.core.domain.Sbom;
import com.zifang.z.security.supplychain.core.domain.SbomCompleteness;
import com.zifang.z.security.supplychain.core.domain.SbomComponent;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SBOM 解析 —— 读 CycloneDX JSON。
 *
 * <p>只做**读入与归一**，不生成 SBOM：生成器是构建工具（syft / cyclonedx-cli）的事，
 * 本仓只消费。
 *
 * <p>⚠️ **完整性单独声明**：CycloneDX 规范没有「这份清单全不全」这个字段，
 * 所以本仓接受一个顶层扩展字段 {@code completeness}
 * （{@code complete} / {@code partial} / {@code unknown}）；
 * **没有这个字段就判 UNKNOWN**——不猜。清单不全却下「无漏洞」的结论是最要命的错。
 */
public final class SbomParser {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** 依赖深度属性的名字（扩展字段）。 */
    public static final String DEPTH_PROPERTY = "zopc:dependency:depth";

    private SbomParser() {
    }

    /**
     * 解析 CycloneDX JSON。
     *
     * @param in JSON 输入流
     * @return 物料清单
     */
    public static Sbom parse(InputStream in) {
        JsonNode root;
        try {
            root = MAPPER.readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException("SBOM JSON 解析失败", e);
        }
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("SBOM 顶层必须是对象");
        }

        String subject = subjectOf(root);
        List<SbomComponent> components = new ArrayList<>();
        for (JsonNode node : root.path("components")) {
            components.add(componentOf(node));
        }

        Map<String, List<String>> dependencies = new LinkedHashMap<>();
        for (JsonNode node : root.path("dependencies")) {
            String ref = node.path("ref").asText(null);
            if (ref == null || ref.isBlank()) {
                continue;
            }
            List<String> dependsOn = new ArrayList<>();
            for (JsonNode child : node.path("dependsOn")) {
                dependsOn.add(child.asText());
            }
            dependencies.put(ref, dependsOn);
        }

        String id = root.path("serialNumber").asText(null);
        if (id == null || id.isBlank()) {
            id = subject;
        }
        String tool = toolOf(root);
        String generatedAt = root.path("metadata").path("timestamp").asText(null);

        return new Sbom(id, subject, components, dependencies, generatedAt, tool, completenessOf(root));
    }

    /**
     * 解析 CycloneDX JSON 文本。
     *
     * @param json JSON 文本
     * @return 物料清单
     */
    public static Sbom parse(String json) {
        return parse(new java.io.ByteArrayInputStream(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }

    private static SbomComponent componentOf(JsonNode node) {
        String name = node.path("name").asText(null);
        String version = node.path("version").asText(null);
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("SBOM 组件缺少 name");
        }
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("SBOM 组件缺少 version: " + name);
        }
        int depth = 1;
        for (JsonNode property : node.path("properties")) {
            if (DEPTH_PROPERTY.equals(property.path("name").asText())) {
                try {
                    depth = Math.max(1, Integer.parseInt(property.path("value").asText("1").trim()));
                } catch (NumberFormatException ignored) {
                    depth = 1;
                }
            }
        }
        List<String> licenses = new ArrayList<>();
        for (JsonNode licenseNode : node.path("licenses")) {
            JsonNode license = licenseNode.path("license");
            String id = license.path("id").asText(null);
            if (id == null || id.isBlank()) {
                id = license.path("name").asText(null);
            }
            if (id != null && !id.isBlank()) {
                licenses.add(id);
            }
        }
        return new SbomComponent(
                name,
                version,
                node.path("purl").asText(null),
                node.path("group").asText(null),
                node.path("type").asText(null),
                licenses,
                node.path("scope").asText(null),
                depth == 1,
                depth);
    }

    private static String subjectOf(JsonNode root) {
        JsonNode component = root.path("metadata").path("component");
        String name = component.path("name").asText(null);
        String version = component.path("version").asText(null);
        if (name == null) {
            name = root.path("serialNumber").asText("unknown");
        }
        return version == null ? name : name + ":" + version;
    }

    private static String toolOf(JsonNode root) {
        JsonNode tools = root.path("metadata").path("tools");
        if (tools.isArray() && tools.size() > 0) {
            return tools.get(0).path("name").asText(null);
        }
        if (tools.isObject()) {
            JsonNode components = tools.path("components");
            if (components.isArray() && components.size() > 0) {
                return components.get(0).path("name").asText(null);
            }
        }
        return null;
    }

    private static SbomCompleteness completenessOf(JsonNode root) {
        String raw = root.path("completeness").asText(null);
        if (raw == null || raw.isBlank()) {
            return SbomCompleteness.UNKNOWN;
        }
        try {
            return SbomCompleteness.valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return SbomCompleteness.UNKNOWN;
        }
    }
}
