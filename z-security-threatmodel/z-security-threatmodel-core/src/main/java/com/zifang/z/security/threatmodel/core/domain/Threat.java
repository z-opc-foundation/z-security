package com.zifang.z.security.threatmodel.core.domain;

/**
 * 一条威胁 —— 攻击者视角的「可能出问题的地方」。
 *
 * <p>⚠️ **本仓产出的威胁是「候选」，不是「事实」**：STRIDE 推导给出的是
 * 「这个流上存在这一类攻击面，值得人看一眼」，不是「这里已经被攻破了」。
 * 定性是人的事，把候选说成事实是这套工具最容易犯的错。
 *
 * @param id              威胁号
 * @param category        STRIDE 类别
 * @param targetElementId 受影响元素号
 * @param flowId          相关数据流（可空）
 * @param attackVector    攻击向量
 * @param description     描述
 * @param score           DREAD 打分
 * @param confidence      置信度（0-100）—— 推导出来的候选置信度天然低于人确认过的
 * @param candidate       是否只是候选（true = 待人工确认）
 */
public record Threat(
        String id,
        StrideCategory category,
        String targetElementId,
        String flowId,
        String attackVector,
        String description,
        DreadScore score,
        int confidence,
        boolean candidate) {

    public Threat {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("威胁号不能为空");
        }
        if (category == null) {
            throw new IllegalArgumentException("威胁类别不能为空: " + id);
        }
        if (attackVector == null || attackVector.isBlank()) {
            throw new IllegalArgumentException("攻击向量不能为空: " + id);
        }
        if (score == null) {
            throw new IllegalArgumentException("缺少 DREAD 打分: " + id);
        }
        if (confidence < 0 || confidence > 100) {
            throw new IllegalArgumentException("置信度必须在 0-100: " + id);
        }
    }

    /** 风险等级。 */
    public RiskLevel level() {
        return score.level();
    }
}
