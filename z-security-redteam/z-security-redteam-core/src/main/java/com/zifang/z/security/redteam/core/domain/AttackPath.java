package com.zifang.z.security.redteam.core.domain;

import java.util.List;

/**
 * 攻击路径 —— 一次授权范围内的对抗演练编排。
 *
 * <p>⚠️ **本仓只推演不攻击**：这里的「步骤」是**检测验证步骤**，
 * 描述的是「在授权测试环境里做什么动作、应该看到什么信号」，
 * 不含可执行的利用代码、不含真实目标地址。
 *
 * @param hypothesisId 关联假设号
 * @param steps        演练步骤（按攻击链顺序）
 * @param boundary     授权边界声明
 */
public record AttackPath(
        String hypothesisId,
        List<Step> steps,
        String boundary) {

    public AttackPath {
        if (hypothesisId == null || hypothesisId.isBlank()) {
            throw new IllegalArgumentException("假设号不能为空");
        }
        if (steps == null) {
            steps = List.of();
        }
        steps = List.copyOf(steps);
        if (boundary == null || boundary.isBlank()) {
            throw new IllegalArgumentException("授权边界不能为空: " + hypothesisId);
        }
    }

    /** 演练的一步。 */
    public record Step(
            int sequence,
            String technique,
            String tactic,
            String objective,
            String expectedSignal,
            CoverageStatus coverage,
            boolean requiresApproval) {

        public Step {
            if (technique == null || technique.isBlank()) {
                throw new IllegalArgumentException("技术号不能为空");
            }
            if (coverage == null) {
                throw new IllegalArgumentException("覆盖状态不能为空: " + technique);
            }
        }
    }

    /** 演练步骤数。 */
    public int stepCount() {
        return steps.size();
    }
}
