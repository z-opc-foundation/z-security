package com.zifang.z.security.detect.core.domain;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * 检测告警 —— 命中一条规则的结论。
 *
 * @param detectionId     告警 id
 * @param ruleId          规则号
 * @param ruleTitle       规则标题
 * @param deviceId        设备 id
 * @param severity        级别
 * @param technique       ATT&CK 技术号
 * @param tactics         ATT&CK 战术
 * @param matchedEventIds 命中事件 id（证据链，供取证仓复盘）
 * @param evidence        命中证据摘要
 * @param detectedAt      检出时间
 * @param recommendation  处置建议
 * @param references      依据条目
 */
public record Detection(
        String detectionId,
        String ruleId,
        String ruleTitle,
        String deviceId,
        Severity severity,
        String technique,
        List<String> tactics,
        List<String> matchedEventIds,
        Map<String, String> evidence,
        Instant detectedAt,
        String recommendation,
        List<String> references) {

    public Detection {
        tactics = tactics == null ? List.of() : List.copyOf(tactics);
        matchedEventIds = matchedEventIds == null ? List.of() : List.copyOf(matchedEventIds);
        evidence = evidence == null ? Map.of() : Map.copyOf(evidence);
        references = references == null ? List.of() : List.copyOf(references);
    }
}
