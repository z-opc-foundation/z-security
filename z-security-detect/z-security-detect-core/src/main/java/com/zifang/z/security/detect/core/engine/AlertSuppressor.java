package com.zifang.z.security.detect.core.engine;

import com.zifang.z.security.detect.core.domain.Detection;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 告警抑制 —— 同一条规则在同一设备上的重复告警收敛。
 *
 * <p>真实终端上同一个问题会反复触发（每轮采集都命中）。不抑制的话告警量会被噪声淹没，
 * 运营侧就会开始无视告警——这比漏报更危险。
 *
 * <p>抑制口径：{@code 规则号 + 设备号} 在抑制窗口内只放行第一条。
 */
public final class AlertSuppressor {

    private final long suppressSeconds;
    private final Map<String, Long> lastSeen = new HashMap<>();

    public AlertSuppressor(long suppressSeconds) {
        if (suppressSeconds <= 0) {
            throw new IllegalArgumentException("抑制窗口必须大于 0");
        }
        this.suppressSeconds = suppressSeconds;
    }

    /**
     * 过滤掉应被抑制的告警。
     *
     * @param detections 原始告警
     * @return 放行的告警
     */
    public List<Detection> suppress(List<Detection> detections) {
        List<Detection> kept = new ArrayList<>();
        long windowMillis = suppressSeconds * 1000L;
        for (Detection detection : detections) {
            String key = detection.ruleId() + "|" + detection.deviceId();
            Long previous = lastSeen.get(key);
            long now = detection.detectedAt().toEpochMilli();
            if (previous != null && now - previous < windowMillis) {
                continue;
            }
            lastSeen.put(key, now);
            kept.add(detection);
        }
        return kept;
    }
}
