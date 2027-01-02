package com.zifang.z.security.threatintel.core.domain;

import java.util.Map;

/**
 * 终端事件（情报侧的最小输入视图）。
 *
 * <p>与采集仓、检测仓同构但独立定义——三仓各自独立发布，跨仓用**数据契约**（NDJSON 行）对接。
 *
 * @param eventId    事件 id
 * @param deviceId   设备 id
 * @param timestamp  事件时间（epoch millis）
 * @param category   事件类别
 * @param action     动作
 * @param subject    主体
 * @param object     客体
 * @param attributes 附加属性
 */
public record EndpointEvent(
        String eventId,
        String deviceId,
        long timestamp,
        String category,
        String action,
        String subject,
        String object,
        Map<String, String> attributes) {

    public EndpointEvent {
        attributes = attributes == null ? Map.of() : Map.copyOf(attributes);
    }
}
