package com.zifang.z.security.detect.core.domain;

import java.util.List;

/**
 * 检测规则 —— 「在什么数据上、什么条件下、多少次算命中」三件事的载体。
 *
 * @param id             规则号（全局唯一）
 * @param title          规则标题
 * @param severity       风险级别
 * @param technique      ATT&CK 技术号（如 T1059），可空
 * @param tactics        ATT&CK 战术（如 Execution）
 * @param dataSource     取数类别（对应终端事件类别）
 * @param conditions     命中条件（全部满足才算命中）
 * @param windowSeconds  判定窗口（秒）——窗口内命中次数达到 threshold 即成告警
 * @param threshold      窗口内所需命中次数
 * @param recommendation 处置建议
 * @param references     依据条目
 */
public record DetectionRule(
        String id,
        String title,
        Severity severity,
        String technique,
        List<String> tactics,
        EventCategory dataSource,
        List<Condition> conditions,
        int windowSeconds,
        int threshold,
        String recommendation,
        List<String> references) {

    public DetectionRule {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("规则 id 不能为空");
        }
        if (title == null || title.isBlank()) {
            throw new IllegalArgumentException("规则标题不能为空: " + id);
        }
        if (severity == null || dataSource == null) {
            throw new IllegalArgumentException("规则字段缺失: " + id);
        }
        if (conditions == null || conditions.isEmpty()) {
            throw new IllegalArgumentException("规则必须带至少一个条件: " + id);
        }
        if (threshold <= 0) {
            throw new IllegalArgumentException("命中阈值必须大于 0: " + id);
        }
        if (windowSeconds <= 0) {
            throw new IllegalArgumentException("判定窗口必须大于 0: " + id);
        }
        tactics = tactics == null ? List.of() : List.copyOf(tactics);
        references = references == null ? List.of() : List.copyOf(references);
    }
}
