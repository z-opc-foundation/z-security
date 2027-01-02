package com.zifang.z.security.redteam.core.domain;

import java.util.List;

/**
 * 威胁画像 —— 「如果这个对手盯上我们，他会走哪条路」。
 *
 * <p>画像是**假设**，不是事实：它描述的是一种合理的攻击者行为模式，
 * 用来驱动「我方能不能发现」的推导。画像里的技术清单来自 ATT&CK，
 * 但「他会用这些技术打我们」这个判断本身需要人来确认。
 *
 * @param id             画像号
 * @param name           画像名
 * @param description    画像描述
 * @param motivation     动机（勒索 / 情报 / 破坏 / 牟利）
 * @param typicalTactics 典型战术（ATT&CK 战术名）
 * @param techniqueIds   典型技术号（ATT&CK，如 T1059）
 * @param priority       画像级关注度（1-10，越高越值得先测）
 */
public record ThreatProfile(
        String id,
        String name,
        String description,
        String motivation,
        List<String> typicalTactics,
        List<String> techniqueIds,
        int priority) {

    public ThreatProfile {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("画像号不能为空");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("画像名不能为空: " + id);
        }
        if (typicalTactics == null) {
            typicalTactics = List.of();
        }
        if (techniqueIds == null) {
            techniqueIds = List.of();
        }
        typicalTactics = List.copyOf(typicalTactics);
        techniqueIds = List.copyOf(techniqueIds);
        if (priority < 1 || priority > 10) {
            throw new IllegalArgumentException("关注度必须在 1-10: " + id);
        }
    }
}
