package com.zifang.z.security.telemetry.core.engine;

import com.zifang.z.security.telemetry.core.domain.EndpointEvent;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.StringJoiner;
import java.util.TreeMap;

/**
 * 事件 id 生成 —— 内容派生的稳定标识。
 *
 * <p>为什么不用随机 UUID：同一份事实在多轮采集里应当**是同一条事件**，
 * 否则跨轮去重、差分与关联都无从谈起。id = 设备 + 类别 + 动作 + 主体 + 客体 + 时间 + 属性 的摘要。
 */
public final class EventIdFactory {

    private EventIdFactory() {
    }

    /**
     * 为事件生成 id。
     *
     * @param event 事件（eventId 字段可为空）
     * @return 事件 id（32 位十六进制）
     */
    public static String idOf(EndpointEvent event) {
        StringJoiner joiner = new StringJoiner("|");
        joiner.add(event.deviceId());
        joiner.add(event.category().name());
        joiner.add(String.valueOf(event.action()));
        joiner.add(String.valueOf(event.subject()));
        joiner.add(String.valueOf(event.object()));
        joiner.add(String.valueOf(event.timestamp().toEpochMilli()));
        joiner.add(attributesDigest(event.attributes()));
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(joiner.toString().getBytes(StandardCharsets.UTF_8))).substring(0, 32);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

    /** 属性摘要：键排序后拼接，保证属性顺序不影响 id。 */
    static String attributesDigest(Map<String, String> attributes) {
        if (attributes == null || attributes.isEmpty()) {
            return "";
        }
        StringJoiner joiner = new StringJoiner(",");
        new TreeMap<>(attributes).forEach((key, value) -> joiner.add(key + "=" + value));
        return joiner.toString();
    }
}
