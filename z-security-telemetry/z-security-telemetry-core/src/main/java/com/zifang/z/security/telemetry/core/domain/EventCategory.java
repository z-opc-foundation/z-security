package com.zifang.z.security.telemetry.core.domain;

/**
 * 终端事件类别 —— 终端数据的统一分类维度。
 *
 * <p>取值对齐 XDR / MITRE ATT&CK 常见数据源族：进程、文件、网络、登录、认证、服务、配置、系统。
 * 检测规则按类别取数（data source），采集器按类别产出。
 */
public enum EventCategory {

    PROCESS("进程活动"),
    FILE("文件变更"),
    NETWORK("网络连接"),
    LOGIN("登录会话"),
    AUTH("认证事件"),
    SERVICE("服务状态"),
    CONFIG("配置变更"),
    SYSTEM("系统信息");

    private final String label;

    EventCategory(String label) {
        this.label = label;
    }

    /** 中文标签（报告与规则说明用）。 */
    public String label() {
        return label;
    }
}
