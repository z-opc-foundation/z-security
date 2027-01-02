package com.zifang.z.security.telemetry.core.domain;

import java.time.Instant;
import java.util.List;

/**
 * 一批采集结果 —— 一次采集回合的产出。
 *
 * @param deviceId   设备标识
 * @param collectedAt 采集完成时间
 * @param events     事件列表
 */
public record TelemetryBatch(String deviceId, Instant collectedAt, List<EndpointEvent> events) {

    public TelemetryBatch {
        events = events == null ? List.of() : List.copyOf(events);
    }

    /** 批次内事件数。 */
    public int size() {
        return events.size();
    }
}
