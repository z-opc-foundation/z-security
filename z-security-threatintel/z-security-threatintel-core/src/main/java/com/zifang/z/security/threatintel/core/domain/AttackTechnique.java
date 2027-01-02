package com.zifang.z.security.threatintel.core.domain;

import java.util.List;

/**
 * ATT&CK 技术元模型条目。
 *
 * @param id          技术号（如 T1059）
 * @param name        技术名
 * @param tactics     所属战术
 * @param platforms   适用平台
 * @param dataSources 取数来源（对应终端事件类别）
 * @param description 说明
 * @param references  依据
 */
public record AttackTechnique(
        String id,
        String name,
        List<String> tactics,
        List<String> platforms,
        List<String> dataSources,
        String description,
        List<String> references) {

    public AttackTechnique {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("技术号不能为空");
        }
        tactics = tactics == null ? List.of() : List.copyOf(tactics);
        platforms = platforms == null ? List.of() : List.copyOf(platforms);
        dataSources = dataSources == null ? List.of() : List.copyOf(dataSources);
        references = references == null ? List.of() : List.copyOf(references);
    }
}
