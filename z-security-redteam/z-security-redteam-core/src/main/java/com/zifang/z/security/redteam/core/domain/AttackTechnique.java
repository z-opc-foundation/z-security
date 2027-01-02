package com.zifang.z.security.redteam.core.domain;

import java.util.List;

/**
 * ATT&CK 技术条目（本仓本地副本）。
 *
 * <p>与 z-security-threatintel 的 ATT&CK 目录**同号同战术**，
 * 但**各仓各存一份**——跨仓共享模型会让两边一起改、一起烂，
 * 契约走「技术号 + 战术名」就够了。
 *
 * @param id         技术号（如 T1059）
 * @param name       技术名
 * @param tactics    所属战术
 * @param dataSources 取数来源（与 z-security-detect 的 EventCategory 同名）
 * @param critical   是否关键路径技术（影响演练顺序与缺口权重）
 */
public record AttackTechnique(
        String id,
        String name,
        List<String> tactics,
        List<String> dataSources,
        boolean critical) {

    public AttackTechnique {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("技术号不能为空");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("技术名不能为空: " + id);
        }
        if (tactics == null) {
            tactics = List.of();
        }
        if (dataSources == null) {
            dataSources = List.of();
        }
        tactics = List.copyOf(tactics);
        dataSources = List.copyOf(dataSources);
    }
}
