package com.zifang.z.security.detect.core.engine;

import com.zifang.z.security.detect.core.domain.Detection;
import com.zifang.z.security.detect.core.domain.DetectionRule;
import com.zifang.z.security.detect.core.domain.EndpointEvent;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 检测引擎 —— 规则 × 事件流 ⇒ 告警。
 *
 * <p>判定口径：
 * <ul>
 *   <li>只取规则声明的数据源类别（避免拿登录事件去撞进程规则）；</li>
 *   <li>条件**全部满足**才算命中（AND 语义，不做 OR 拼装——OR 会让规则语义失控）；</li>
 *   <li>窗口内命中次数 ≥ 阈值 ⇒ 一条告警；</li>
 *   <li>同一簇窗口只出**一条**告警（不是每多一条事件就多一条告警）。</li>
 * </ul>
 */
public final class DetectionEngine {

    private final List<DetectionRule> rules;

    public DetectionEngine(List<DetectionRule> rules) {
        this.rules = List.copyOf(rules);
    }

    /**
     * 对一批事件做检测。
     *
     * @param events 事件流
     * @return 告警列表
     */
    public List<Detection> detect(List<EndpointEvent> events) {
        List<Detection> detections = new ArrayList<>();
        for (DetectionRule rule : rules) {
            detections.addAll(detectByRule(rule, events));
        }
        return detections;
    }

    private List<Detection> detectByRule(DetectionRule rule, List<EndpointEvent> events) {
        List<EndpointEvent> matched = events.stream()
                .filter(event -> event.category() == rule.dataSource())
                .filter(event -> rule.conditions().stream().allMatch(condition -> ConditionEvaluator.matches(condition, event)))
                .sorted(Comparator.comparingLong(EndpointEvent::timestamp))
                .toList();
        if (matched.isEmpty()) {
            return List.of();
        }

        List<Detection> detections = new ArrayList<>();
        long windowMillis = rule.windowSeconds() * 1000L;
        int index = 0;
        while (index < matched.size()) {
            long start = matched.get(index).timestamp();
            int end = index;
            while (end < matched.size() && matched.get(end).timestamp() - start < windowMillis) {
                end++;
            }
            int count = end - index;
            if (count >= rule.threshold()) {
                List<EndpointEvent> cluster = matched.subList(index, end);
                detections.add(toDetection(rule, cluster));
                index = end;
            } else {
                index++;
            }
        }
        return detections;
    }

    private Detection toDetection(DetectionRule rule, List<EndpointEvent> cluster) {
        List<String> eventIds = cluster.stream().map(EndpointEvent::eventId).toList();
        Map<String, String> evidence = new LinkedHashMap<>();
        EndpointEvent first = cluster.get(0);
        evidence.put("deviceId", first.deviceId());
        evidence.put("category", first.category().name());
        evidence.put("action", first.action());
        evidence.put("object", first.object());
        evidence.put("matchedCount", String.valueOf(cluster.size()));
        evidence.put("windowSeconds", String.valueOf(rule.windowSeconds()));

        return new Detection(
                rule.id() + "@" + first.deviceId() + "@" + first.timestamp(),
                rule.id(),
                rule.title(),
                first.deviceId(),
                rule.severity(),
                rule.technique(),
                rule.tactics(),
                eventIds,
                evidence,
                Instant.ofEpochMilli(first.timestamp()),
                rule.recommendation(),
                rule.references());
    }

    /** 已装载规则。 */
    public List<DetectionRule> rules() {
        return rules;
    }
}
