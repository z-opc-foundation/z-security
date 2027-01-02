package com.zifang.z.security.detect.core.domain;

/**
 * 终端事件（检测侧的最小输入视图）。
 *
 * <p>只取检测需要的字段：时间、设备、类别、动作、主体、客体、结果、属性。
 * 与 z-security-telemetry 的 {@code EndpointEvent} 同构但独立定义——
 * 采集仓与检测仓各自发布，跨仓用**数据契约**（NDJSON 行）对接，不靠代码依赖。
 *
 * @param eventId    事件 id
 * @param deviceId   设备 id
 * @param timestamp  事件时间（epoch millis）
 * @param category   事件类别
 * @param action     动作
 * @param subject    主体
 * @param object     客体
 * @param outcome    结果
 * @param attributes 附加属性
 */
public record EndpointEvent(
        String eventId,
        String deviceId,
        long timestamp,
        EventCategory category,
        String action,
        String subject,
        String object,
        String outcome,
        java.util.Map<String, String> attributes) {

    public EndpointEvent {
        attributes = attributes == null ? java.util.Map.of() : java.util.Map.copyOf(attributes);
    }
}
