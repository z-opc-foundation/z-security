package com.zifang.z.security.telemetry.core.engine;

import com.zifang.z.security.telemetry.core.domain.EndpointEvent;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 事件去重 —— 让「同一事实不重复上报、事实变化必须上报」。
 *
 * <p>去重键 = 类别 + 动作 + 主体 + 客体（不含属性），属性摘要用于判「变了没」：
 * <ul>
 *   <li>同键同属性 ⇒ 重复，丢弃；</li>
 *   <li>同键**属性变了** ⇒ 保留并标记为 {@code CHANGE}（配置漂移、端口变更、进程换人跑就是这样暴露的）。</li>
 * </ul>
 *
 * <p>跨批次状态可保留（见 {@link #seen()}），这样第二轮采集才知道「相对上一轮变了」。
 */
public final class EventDeduplicator {

    private final Map<String, String> seen = new HashMap<>();

    /**
     * 去重一批事件。
     *
     * @param events 本轮事件
     * @return 保留后的事件（重复的已剔除，变化的已改写为 CHANGE 动作）
     */
    public List<EndpointEvent> deduplicate(List<EndpointEvent> events) {
        List<EndpointEvent> kept = new ArrayList<>();
        for (EndpointEvent event : events) {
            String key = dedupKey(event);
            String fingerprint = EventIdFactory.attributesDigest(event.attributes());
            String previous = seen.put(key, fingerprint);
            if (previous == null) {
                kept.add(withId(event));
                continue;
            }
            if (previous.equals(fingerprint)) {
                continue;
            }
            kept.add(withId(withAction(event, "CHANGE")));
        }
        return kept;
    }

    /** 已见事实表（供宿主做跨轮差分与状态落盘）。 */
    public Map<String, String> seen() {
        return Map.copyOf(seen);
    }

    /** 清空已见事实。 */
    public void reset() {
        seen.clear();
    }

    static String dedupKey(EndpointEvent event) {
        return event.category().name() + "|" + event.action() + "|" + event.subject() + "|" + event.object();
    }

    private EndpointEvent withId(EndpointEvent event) {
        if (event.eventId() != null && !event.eventId().isBlank()) {
            return event;
        }
        return new EndpointEvent(EventIdFactory.idOf(event), event.deviceId(), event.timestamp(), event.category(),
                event.action(), event.subject(), event.object(), event.outcome(), event.attributes(), event.source());
    }

    private EndpointEvent withAction(EndpointEvent event, String action) {
        return new EndpointEvent("", event.deviceId(), event.timestamp(), event.category(), action,
                event.subject(), event.object(), event.outcome(), event.attributes(), event.source());
    }
}
