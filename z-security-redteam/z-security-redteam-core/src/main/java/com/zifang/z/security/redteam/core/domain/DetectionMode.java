package com.zifang.z.security.redteam.core.domain;

/**
 * 检测模式 —— 「看到了」和「能处置」不是一回事。
 *
 * <p>紫队做覆盖度分析时，最容易出的错是数规则条数：有规则就当覆盖了。
 * 实际上 {@code LOG_ONLY} 只在日志里留痕，人不看就等于没有；
 * {@code ALERT} 才进告警队列；{@code BLOCK}/{@code ISOLATE} 才能真正拦住。
 */
public enum DetectionMode {

    /** 仅留痕：数据被采集了，但不会主动告诉任何人。 */
    LOG_ONLY("仅留痕", 1),
    /** 告警：会产生告警，需要有人或系统去看。 */
    ALERT("告警", 2),
    /** 阻断：动作会被直接拒绝。 */
    BLOCK("阻断", 3),
    /** 隔离：动作不会被拒绝，但目标会被隔离。 */
    ISOLATE("隔离", 4);

    private final String label;
    private final int rank;

    DetectionMode(String label, int rank) {
        this.label = label;
        this.rank = rank;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 强度序（越大越强）。 */
    public int rank() {
        return rank;
    }

    /** 是否能对人或系统形成提示（仅留痕不算）。 */
    public boolean alerting() {
        return rank >= ALERT.rank;
    }
}
