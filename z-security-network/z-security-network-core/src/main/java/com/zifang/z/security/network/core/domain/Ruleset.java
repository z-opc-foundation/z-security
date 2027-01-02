package com.zifang.z.security.network.core.domain;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** 一套规则表（规则按 order 升序，order 唯一）+ 区域定义 + 缺省策略声明。 */
public final class Ruleset {

    private final List<FirewallRule> rules;
    private final Map<String, Zone> zones;
    private final DefaultPolicy defaultPolicy;

    public Ruleset(List<FirewallRule> rules, List<Zone> zones, DefaultPolicy defaultPolicy) {
        List<FirewallRule> sorted = new ArrayList<>(rules == null ? List.of() : rules);
        sorted.sort(Comparator.comparingInt(FirewallRule::order));
        Map<Integer, String> seenOrder = new LinkedHashMap<>();
        for (FirewallRule rule : sorted) {
            if (seenOrder.put(rule.order(), rule.ruleId()) != null) {
                throw new IllegalArgumentException("规则 order 重复：" + rule.order());
            }
        }
        Map<String, Zone> zoneMap = new LinkedHashMap<>();
        if (zones != null) {
            for (Zone zone : zones) {
                if (zoneMap.put(zone.zoneId(), zone) != null) {
                    throw new IllegalArgumentException("区域定义重复：" + zone.zoneId());
                }
            }
        }
        this.rules = Collections.unmodifiableList(sorted);
        this.zones = Collections.unmodifiableMap(zoneMap);
        this.defaultPolicy = defaultPolicy == null ? DefaultPolicy.UNKNOWN : defaultPolicy;
    }

    public List<FirewallRule> rules() {
        return rules;
    }

    public Map<String, Zone> zones() {
        return zones;
    }

    public DefaultPolicy defaultPolicy() {
        return defaultPolicy;
    }

    public Optional<Zone> zone(String zoneId) {
        return Optional.ofNullable(zones.get(zoneId));
    }
}
