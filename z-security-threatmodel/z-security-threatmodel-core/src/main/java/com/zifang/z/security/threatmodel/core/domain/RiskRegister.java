package com.zifang.z.security.threatmodel.core.domain;

import java.util.List;

/**
 * 风险登记册 —— 一次威胁建模的完整结论。
 *
 * @param systemName   系统名
 * @param threats      威胁清单
 * @param matrix       控制矩阵
 * @param attackPaths  高可行性攻击路径
 * @param generatedAt  生成时间
 */
public record RiskRegister(
        String systemName,
        List<Threat> threats,
        SecurityControlMatrix matrix,
        List<AttackPath> attackPaths,
        String generatedAt) {

    public RiskRegister {
        threats = threats == null ? List.of() : List.copyOf(threats);
        attackPaths = attackPaths == null ? List.of() : List.copyOf(attackPaths);
    }

    /** 按风险等级排序的威胁（从高到低）。 */
    public List<Threat> bySeverity() {
        return threats.stream()
                .sorted((a, b) -> {
                    // RiskLevel 枚举序：CRITICAL(0) → LOW(3)，序小 = 风险高 ⇒ 升序排即从高到低
                    int c = a.level().ordinal() - b.level().ordinal();
                    return c != 0 ? c : Double.compare(b.score().score(), a.score().score());
                })
                .toList();
    }

    /** 最高风险等级。 */
    public RiskLevel topLevel() {
        return bySeverity().isEmpty() ? RiskLevel.LOW : bySeverity().get(0).level();
    }
}
