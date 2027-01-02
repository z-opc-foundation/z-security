package com.zifang.z.security.vuln.core.domain;

/**
 * 资产 —— 漏洞挂在「哪台机器 / 哪个系统」上。
 *
 * @param assetId          资产标识（唯一）
 * @param name             资产名
 * @param owner            责任团队（按 owner 汇总用）
 * @param criticality      关键度
 * @param internetExposed  是否互联网暴露（高优先判定因子 + 风险排序因子）
 * @param zone             网络区域（可选）
 */
public record Asset(
        String assetId,
        String name,
        String owner,
        AssetCriticality criticality,
        boolean internetExposed,
        String zone) {

    public Asset {
        if (assetId == null || assetId.isBlank()) {
            throw new IllegalArgumentException("资产标识 assetId 不能为空");
        }
        if (name == null || name.isBlank()) {
            name = assetId;
        }
        if (owner == null || owner.isBlank()) {
            throw new IllegalArgumentException("资产责任团队 owner 不能为空: " + assetId);
        }
        if (criticality == null) {
            throw new IllegalArgumentException("资产关键度 criticality 不能为空: " + assetId);
        }
    }
}
