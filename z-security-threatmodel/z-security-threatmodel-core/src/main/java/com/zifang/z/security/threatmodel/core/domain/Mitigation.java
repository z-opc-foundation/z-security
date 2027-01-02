package com.zifang.z.security.threatmodel.core.domain;

import java.util.List;

/**
 * 缓解措施 —— 对威胁的处置。
 *
 * @param id        措施号
 * @param threatIds 覆盖的威胁号
 * @param measures  具体做法
 * @param type      控制类型
 * @param owner     责任方
 * @param status    落实状态
 */
public record Mitigation(
        String id,
        List<String> threatIds,
        List<String> measures,
        MitigationType type,
        String owner,
        MitigationStatus status) {

    public Mitigation {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("措施号不能为空");
        }
        if (threatIds == null || threatIds.isEmpty()) {
            throw new IllegalArgumentException("措施必须覆盖至少一个威胁: " + id);
        }
        if (measures == null || measures.isEmpty()) {
            throw new IllegalArgumentException("措施必须写明具体做法: " + id);
        }
        if (type == null || status == null) {
            throw new IllegalArgumentException("措施字段缺失: " + id);
        }
        threatIds = List.copyOf(threatIds);
        measures = List.copyOf(measures);
    }
}
