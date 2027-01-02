package com.zifang.z.security.redteam.core.domain;

import java.util.List;

/**
 * 检测能力 —— 我方已有的、对某个 ATT&CK 技术的检测手段。
 *
 * <p>本仓**不依赖** z-security-detect 的模型（跨仓耦合会让两边一起烂），
 * 而是用一份独立的精简契约：能力号 + 技术号 + 战术 + 检测模式 + 取数来源。
 * 宿主从 detect 仓导出规则时映射过来即可。
 *
 * @param id         能力号
 * @param title      能力标题
 * @param technique  覆盖的 ATT&CK 技术号（如 T1110）
 * @param tactics    覆盖的战术
 * @param mode       检测模式（留痕 / 告警 / 阻断 / 隔离）
 * @param dataSource 取数来源（对应终端事件类别）
 * @param notes      备注
 */
public record DetectionCapability(
        String id,
        String title,
        String technique,
        List<String> tactics,
        DetectionMode mode,
        String dataSource,
        String notes) {

    public DetectionCapability {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("能力号不能为空");
        }
        if (title == null || title.isBlank()) {
            throw new IllegalArgumentException("能力标题不能为空: " + id);
        }
        if (technique == null || technique.isBlank()) {
            throw new IllegalArgumentException("能力必须绑定一个 ATT&CK 技术号: " + id);
        }
        if (mode == null) {
            throw new IllegalArgumentException("检测模式不能为空: " + id);
        }
        if (tactics == null) {
            tactics = List.of();
        }
        tactics = List.copyOf(tactics);
    }

    /** 是否能告警（仅留痕不算）。 */
    public boolean alerting() {
        return mode.alerting();
    }
}
