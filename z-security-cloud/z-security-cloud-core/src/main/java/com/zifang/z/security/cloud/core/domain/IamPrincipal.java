package com.zifang.z.security.cloud.core.domain;

import java.util.List;

/**
 * IAM 主体（从 type=IAM 的 CloudResource 属性解析而来）。
 *
 * <p>可空字段（Boolean / Integer）的 {@code null} 表示<b>快照未声明或不可解析</b> ⇒ 引擎记 UNKNOWN，不做合规假设。
 *
 * @param id                 主体 id（= 资源 id）
 * @param type               主体类型（null ⇒ UNKNOWN_CONFIG）
 * @param mfaEnabled         MFA 是否开启
 * @param accessKeyAgeDays   Access Key 已存在天数
 * @param policies           策略列表
 * @param policiesDeclared   快照是否声明了 policies 字段（缺该字段 ⇒ 策略类检查记 UNKNOWN）
 * @param trustPrincipal     信任主体（ROLE 用）
 * @param assumeFromAny      信任域是否任意（assumeFromAny=true 等价于信任 *）
 * @param lastUsedDaysAgo    最近使用距今天数（可空）
 */
public record IamPrincipal(
        String id,
        PrincipalType type,
        Boolean mfaEnabled,
        Integer accessKeyAgeDays,
        List<IamPolicy> policies,
        boolean policiesDeclared,
        String trustPrincipal,
        Boolean assumeFromAny,
        Integer lastUsedDaysAgo) {

    public IamPrincipal {
        policies = policies == null ? List.of() : List.copyOf(policies);
    }

    /** 信任域是否为 *（或 assumeFromAny=true）。 */
    public boolean trustWildcard() {
        boolean star = trustPrincipal != null && "*".equals(trustPrincipal.trim());
        return star || Boolean.TRUE.equals(assumeFromAny);
    }
}
