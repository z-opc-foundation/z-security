package com.zifang.z.security.redteam.core.domain;

import java.util.List;

/**
 * 检测工程待办 —— 一个缺口对应一条「该写什么检测」的待办。
 *
 * <p>紫队真正的产出不是「发现了几个盲区」，而是**检测工程 backlog**：
 * 每个盲区都要变成一条可排期的检测建设任务，否则演练只是演了一遍。
 *
 * @param id                待办号
 * @param technique         ATT&CK 技术号
 * @param tactic            涉及战术
 * @param coverage          当前覆盖状态
 * @param suggestedDataSource 建议取数来源（与 EventCategory 同名）
 * @param suggestedRule     建议规则骨架（描述性草稿，非成品规则）
 * @param priority          优先级（1-10）
 * @param rationale         为什么这条要做
 */
public record DetectionBacklogItem(
        String id,
        String technique,
        String tactic,
        CoverageStatus coverage,
        List<String> suggestedDataSource,
        String suggestedRule,
        int priority,
        String rationale) {

    public DetectionBacklogItem {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("待办号不能为空");
        }
        if (technique == null || technique.isBlank()) {
            throw new IllegalArgumentException("待办必须绑定技术号: " + id);
        }
        if (coverage == null) {
            throw new IllegalArgumentException("待办必须带覆盖状态: " + id);
        }
        if (suggestedDataSource == null) {
            suggestedDataSource = List.of();
        }
        suggestedDataSource = List.copyOf(suggestedDataSource);
        if (priority < 1 || priority > 10) {
            throw new IllegalArgumentException("优先级必须在 1-10: " + id);
        }
    }
}
