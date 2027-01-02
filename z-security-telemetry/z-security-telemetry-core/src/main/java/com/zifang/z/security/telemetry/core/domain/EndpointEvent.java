package com.zifang.z.security.telemetry.core.domain;

import java.time.Instant;
import java.util.Map;

/**
 * 终端事件 —— 终端侧事实的统一载体。
 *
 * <p>一条事件只描述**发生了什么**（事实），不表达**判断**（判定归 z-security-detect）。
 * 这条边界是终端安全线能拆成多个独立能力仓的前提：采集仓不掺检测逻辑。
 *
 * @param eventId    事件唯一标识（同设备同事实可重复采集，故由内容派生）
 * @param deviceId   设备标识
 * @param timestamp  发生时间
 * @param category   事件类别
 * @param action     动作（EXEC / LISTEN / LOGIN / CHANGE / HASH …）
 * @param subject    主体（用户、进程、服务名）
 * @param object     客体（文件、端口、地址、路径）
 * @param outcome    结果（SUCCESS / FAILURE / UNKNOWN）
 * @param attributes 附加属性（键值对，规则可按其取值做条件匹配）
 * @param source     采集来源（探测器名）
 */
public record EndpointEvent(
        String eventId,
        String deviceId,
        Instant timestamp,
        EventCategory category,
        String action,
        String subject,
        String object,
        String outcome,
        Map<String, String> attributes,
        String source) {

    public EndpointEvent {
        // eventId 允许为空 = 「待生成」：探测器只负责造事实，id 由去重层按内容派生补齐。
        eventId = eventId == null ? "" : eventId;
        if (deviceId == null || deviceId.isBlank()) {
            throw new IllegalArgumentException("设备 id 不能为空");
        }
        if (timestamp == null) {
            throw new IllegalArgumentException("事件时间不能为空: " + eventId);
        }
        if (category == null || action == null) {
            throw new IllegalArgumentException("事件类别与动作不能为空: " + eventId);
        }
        attributes = attributes == null ? Map.of() : Map.copyOf(attributes);
    }

    /** 便捷工厂：事件 id 由外部生成（内容派生，见 EventIdFactory）。 */
    public static EndpointEvent of(String eventId, String deviceId, Instant timestamp, EventCategory category,
                                   String action, String subject, String object, String outcome,
                                   Map<String, String> attributes, String source) {
        return new EndpointEvent(eventId, deviceId, timestamp, category, action, subject, object, outcome, attributes, source);
    }
}
