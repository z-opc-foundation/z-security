package com.zifang.z.security.response.core.domain;

/**
 * 响应动作类型 —— 处置面能做的几类事。
 *
 * <p>标注了**是否需要特权/宿主通道**：本仓只做无特权可执行的动作；
 * 需要系统级特权的（断网、封禁、改防火墙）交宿主执行，本仓产出动作与建议，不硬凑。
 */
public enum ResponseActionType {

    KILL_PROCESS("终止进程", false),
    QUARANTINE_FILE("隔离文件", false),
    COLLECT_EVIDENCE("采集证据", false),
    DISABLE_SERVICE("停用服务", true),
    BLOCK_ADDRESS("封禁地址", true),
    ISOLATE_DEVICE("隔离设备", true),
    NOTIFY("通知", true);

    private final String label;
    private final boolean privileged;

    ResponseActionType(String label, boolean privileged) {
        this.label = label;
        this.privileged = privileged;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否需要特权/宿主通道才能执行。 */
    public boolean privileged() {
        return privileged;
    }
}
