package com.zifang.z.security.compliance.core.domain;

/**
 * 合规框架 —— 内置两套：等保 2.0（DJCP_2_0）与 ISO/IEC 27001。
 *
 * <p>未知框架一律抛 {@link IllegalArgumentException}（不静默回落到默认框架）。
 */
public enum ComplianceFramework {

    /** 网络安全等级保护 2.0（GB/T 22239-2019）。 */
    DJCP_2_0("等保 2.0", 3),
    /** ISO/IEC 27001 信息安全管理体系（Annex A 控制项）。 */
    ISO_27001("ISO 27001", 0);

    private final String label;
    private final int defaultLevel;

    ComplianceFramework(String label, int defaultLevel) {
        this.label = label;
        this.defaultLevel = defaultLevel;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 未指定等级时的默认评估等级（等保默认 LEVEL_3；ISO 无等级概念 ⇒ 0）。 */
    public int defaultLevel() {
        return defaultLevel;
    }

    /**
     * 解析框架名（大小写不敏感；支持短名 DJCP / DJCP_2_0 / 等保2.0 / ISO / ISO_27001 / ISO27001）。
     *
     * @param raw 原始值
     * @return 框架
     */
    public static ComplianceFramework parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("合规框架 framework 不能为空");
        }
        String v = raw.trim();
        String normalized = v.toUpperCase().replace('-', '_').replace(' ', '_');
        switch (normalized) {
            case "DJCP_2_0", "DJCP_2.0", "DJCP", "DJCP2", "等保2.0", "等保2_0":
                return DJCP_2_0;
            case "ISO_27001", "ISO27001", "ISO_27001:2013", "ISO27001:2013", "ISO/IEC_27001":
                return ISO_27001;
            default:
                throw new IllegalArgumentException("未知合规框架: " + raw
                        + "（支持: DJCP_2_0 / ISO_27001）");
        }
    }
}
