package com.zifang.z.security.supplychain.core.domain;

import java.util.List;

/**
 * SBOM 组件 —— 清单里的一个软件单元。
 *
 * @param name             组件名（如 jackson-databind）
 * @param version          版本号（如 2.15.2）
 * @param purl             包唯一标识（purl）
 * @param group            组 / 命名空间
 * @param type             组件类型（库 / 应用 / 框架 / 容器）
 * @param licenses         SPDX 许可证号（可能为空、可能认不出）
 * @param scope            依赖范围（必需 / 可选 / 已排除）
 * @param directDependency 是否直接依赖
 * @param depth            依赖树深度（直接依赖 = 1）
 */
public record SbomComponent(
        String name,
        String version,
        String purl,
        String group,
        String type,
        List<String> licenses,
        String scope,
        boolean directDependency,
        int depth) {

    public SbomComponent {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("组件名不能为空");
        }
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("组件版本不能为空: " + name);
        }
        if (licenses == null) {
            licenses = List.of();
        }
        licenses = List.copyOf(licenses);
        if (depth < 1) {
            throw new IllegalArgumentException("依赖深度至少为 1: " + name);
        }
    }

    /** 组件坐标（group:name:version）。 */
    public String coordinate() {
        String g = group == null || group.isBlank() ? "" : group + ":";
        return g + name + ":" + version;
    }

    /** 是否带有至少一个认得出的 SPDX 许可证号。 */
    public boolean hasRecognizedLicense() {
        return !licenses.isEmpty();
    }
}
