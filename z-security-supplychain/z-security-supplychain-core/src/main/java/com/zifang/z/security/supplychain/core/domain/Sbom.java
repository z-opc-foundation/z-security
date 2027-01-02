package com.zifang.z.security.supplychain.core.domain;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SBOM —— 软件物料清单。
 *
 * <p>⚠️ **清单的完整性是一等事实**：SBOM 里没有的组件，
 * 是「我们不知道」，不是「没有漏洞」。所以清单必须带
 * {@link SbomCompleteness}，准入闸据此决定「无漏洞」这句话能不能说出口。
 *
 * @param id           清单号
 * @param subject      清单描述的主体（制品名 + 版本）
 * @param components   组件清单
 * @param dependencies 依赖图（组件 ref ⇒ 它依赖的 ref 列表）
 * @param generatedAt  生成时间
 * @param tool         生成工具
 * @param completeness 清单完整性声明
 */
public record Sbom(
        String id,
        String subject,
        List<SbomComponent> components,
        Map<String, List<String>> dependencies,
        String generatedAt,
        String tool,
        SbomCompleteness completeness) {

    public Sbom {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("清单号不能为空");
        }
        if (components == null) {
            components = List.of();
        }
        components = List.copyOf(components);
        if (dependencies == null) {
            dependencies = Map.of();
        }
        Map<String, List<String>> copied = new LinkedHashMap<>();
        dependencies.forEach((k, v) -> copied.put(k, v == null ? List.of() : List.copyOf(v)));
        dependencies = Collections.unmodifiableMap(copied);
        if (completeness == null) {
            throw new IllegalArgumentException("清单完整性不能为空: " + id);
        }
    }

    /** 直接依赖。 */
    public List<SbomComponent> directDependencies() {
        return components.stream().filter(SbomComponent::directDependency).toList();
    }

    /** 传递依赖。 */
    public List<SbomComponent> transitiveDependencies() {
        return components.stream().filter(c -> !c.directDependency()).toList();
    }

    /** 按组件名找。 */
    public java.util.Optional<SbomComponent> component(String name) {
        return components.stream().filter(c -> c.name().equals(name)).findFirst();
    }

    /** 组件数。 */
    public int size() {
        return components.size();
    }
}
