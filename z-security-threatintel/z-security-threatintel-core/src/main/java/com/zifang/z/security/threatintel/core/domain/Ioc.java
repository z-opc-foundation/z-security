package com.zifang.z.security.threatintel.core.domain;

import java.time.Instant;
import java.util.List;

/**
 * 一条 IOC —— 「什么值是坏的、可信度多少、谁发布的」。
 *
 * @param id         指标号
 * @param type       类型
 * @param value      指标值
 * @param severity   严重级别
 * @param confidence 可信度（0-100）
 * @param firstSeen  首次出现
 * @param lastSeen   最近出现
 * @param tags       标签
 * @param source     来源
 * @param references 依据
 */
public record Ioc(
        String id,
        IocType type,
        String value,
        Severity severity,
        int confidence,
        Instant firstSeen,
        Instant lastSeen,
        List<String> tags,
        String source,
        List<String> references) {

    public Ioc {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("指标号不能为空");
        }
        if (type == null || value == null || value.isBlank()) {
            throw new IllegalArgumentException("指标字段缺失: " + id);
        }
        if (confidence < 0 || confidence > 100) {
            throw new IllegalArgumentException("可信度必须在 0-100: " + id);
        }
        tags = tags == null ? List.of() : List.copyOf(tags);
        references = references == null ? List.of() : List.copyOf(references);
    }

    /** 严重级别。 */
    public enum Severity {
        INFO,
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }
}
