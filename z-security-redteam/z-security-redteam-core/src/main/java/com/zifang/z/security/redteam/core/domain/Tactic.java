package com.zifang.z.security.redteam.core.domain;

/**
 * ATT&CK 战术 —— 攻击链的阶段顺序。
 *
 * <p>枚举顺序**就是攻击链顺序**，这是刻意的：编排演练步骤时按枚举序排，
 * 天然得到「先侦察 → 后横向 → 最后影响」的正确次序，不需要额外的阶段映射表。
 */
public enum Tactic {

    RECONNAISSANCE("侦察"),
    RESOURCE_DEVELOPMENT("资源开发"),
    INITIAL_ACCESS("初始访问"),
    EXECUTION("执行"),
    PERSISTENCE("持久化"),
    PRIVILEGE_ESCALATION("权限提升"),
    DEFENSE_EVASION("防御绕过"),
    CREDENTIAL_ACCESS("凭据访问"),
    DISCOVERY("发现"),
    LATERAL_MOVEMENT("横向移动"),
    COLLECTION("收集"),
    COMMAND_AND_CONTROL("命令与控制"),
    EXFILTRATION("数据外传"),
    IMPACT("影响");

    private final String label;

    Tactic(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 攻击链上的位置（0 起）。 */
    public int order() {
        return ordinal();
    }

    /** 按 ATT&CK 英文名解析（如 Execution / Initial Access），解析不了返回 null。 */
    public static Tactic fromName(String name) {
        if (name == null || name.isBlank()) {
            return null;
        }
        String normalized = normalize(name);
        for (Tactic t : values()) {
            if (normalize(t.name()).equals(normalized)) {
                return t;
            }
        }
        return null;
    }

    /** 归一化：空格与连字符统一成下划线，ATT&CK 写法是 "Initial Access"，枚举名是 INITIAL_ACCESS。 */
    private static String normalize(String value) {
        return value.trim().replace(' ', '_').replace('-', '_').toUpperCase();
    }
}
