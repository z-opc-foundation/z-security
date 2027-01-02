package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.EndpointEvent;
import com.zifang.z.security.threatintel.core.domain.HuntFinding;
import com.zifang.z.security.threatintel.core.domain.HuntQuery;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * 狩猎引擎 —— 带假设地翻历史事件。
 *
 * <p>狩猎与检测的区别：检测是**规则先定、被动等**；狩猎是**假设先立、主动翻**。
 * 本引擎提供最小可用的假设查询（类别 + 字段 + 时间窗），够用且不臆造复杂查询语言。
 */
public final class HuntEngine {

    /**
     * 执行一次狩猎查询。
     *
     * @param events 事件流
     * @param query  查询
     * @return 命中结论；无命中返回空（调用方据此判定「本次无发现」）
     */
    public HuntFinding hunt(List<EndpointEvent> events, HuntQuery query) {
        long now = events.stream().mapToLong(EndpointEvent::timestamp).max().orElse(0L);
        long windowMillis = Math.max(0, query.windowMinutes()) * 60_000L;
        long since = now - windowMillis;

        List<String> matchedIds = new ArrayList<>();
        for (EndpointEvent event : events) {
            if (event.timestamp() < since) {
                continue;
            }
            if (query.category() != null && !query.category().isBlank()
                    && !event.category().equalsIgnoreCase(query.category())) {
                continue;
            }
            if (matches(event, query)) {
                matchedIds.add(event.eventId());
            }
        }
        if (matchedIds.isEmpty()) {
            return new HuntFinding(query.queryId(), query.title(), List.of(), 0, query.windowMinutes(), "本次查询无发现");
        }
        return new HuntFinding(query.queryId(), query.title(), matchedIds, matchedIds.size(), query.windowMinutes(),
                "命中 " + matchedIds.size() + " 条事件");
    }

    private static boolean matches(EndpointEvent event, HuntQuery query) {
        String actual = valueOf(query.field(), event);
        if (actual == null) {
            return false;
        }
        return switch (query.operator()) {
            case EQUALS -> actual.equalsIgnoreCase(query.value());
            case CONTAINS -> actual.toLowerCase(Locale.ROOT).contains(query.value().toLowerCase(Locale.ROOT));
        };
    }

    static String valueOf(String field, EndpointEvent event) {
        if (field == null) {
            return null;
        }
        return switch (field) {
            case "object" -> event.object();
            case "subject" -> event.subject();
            case "action" -> event.action();
            case "category" -> event.category();
            case "deviceId" -> event.deviceId();
            default -> {
                if (field.startsWith("attributes.")) {
                    yield event.attributes().get(field.substring("attributes.".length()));
                }
                yield null;
            }
        };
    }
}
