package com.zifang.z.security.network.core.engine;

import com.zifang.util.core.lang.StringUtil;

import com.zifang.z.security.network.core.domain.DefaultPolicy;
import com.zifang.z.security.network.core.domain.FirewallRule;
import com.zifang.z.security.network.core.domain.MatchValue;
import com.zifang.z.security.network.core.domain.PortRange;
import com.zifang.z.security.network.core.domain.Protocol;
import com.zifang.z.security.network.core.domain.RuleAction;
import com.zifang.z.security.network.core.domain.Ruleset;
import com.zifang.z.security.network.core.domain.SegmentationPolicy;
import com.zifang.z.security.network.core.domain.Zone;
import org.yaml.snakeyaml.Yaml;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 规则表 / 分段策略的解析器（YAML 或 JSON 经 Jackson 转成 Map 后共用）。
 *
 * <p>非法 CIDR、端口、动作一律抛 {@link IllegalArgumentException}（由 web 层转 400），
 * 不静默当 ANY。
 */
public final class NetworkSpecParser {

    private NetworkSpecParser() {
    }

    public static Map<String, Object> loadYaml(InputStream in) {
        Object loaded = new Yaml().load(in);
        if (!(loaded instanceof Map<?, ?>)) {
            throw new IllegalArgumentException("YAML 顶层必须是对象");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) loaded;
        return map;
    }

    public static List<Zone> parseZones(Object node) {
        List<Zone> zones = new ArrayList<>();
        if (node == null) {
            return zones;
        }
        if (!(node instanceof List<?> list)) {
            throw new IllegalArgumentException("zones 必须是数组");
        }
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> m)) {
                throw new IllegalArgumentException("zones 的每一项必须是对象");
            }
            String id = StringUtil.toString(m.get("zoneId") != null ? m.get("zoneId") : m.get("id"));
            if (id == null || id.isBlank()) {
                throw new IllegalArgumentException("zone 缺少 zoneId");
            }
            String name = StringUtil.toString(m.get("name"));
            int trust = m.get("trust") == null ? 50 : Integer.parseInt(String.valueOf(m.get("trust")).trim());
            boolean facing = bool(m.get("internetFacing"));
            zones.add(new Zone(id.trim(), name, trust, facing));
        }
        return zones;
    }

    public static Ruleset parseRuleset(Map<String, Object> root) {
        if (root == null) {
            throw new IllegalArgumentException("规则表请求体不能为空");
        }
        List<Zone> zones = parseZones(root.get("zones"));
        DefaultPolicy defaultPolicy = DefaultPolicy.parse(StringUtil.toString(root.get("defaultPolicy")));
        Object rulesNode = root.get("rules");
        if (!(rulesNode instanceof List<?> list)) {
            throw new IllegalArgumentException("rules 必须是数组");
        }
        List<FirewallRule> rules = new ArrayList<>();
        int index = 0;
        for (Object item : list) {
            index++;
            if (!(item instanceof Map<?, ?> m)) {
                throw new IllegalArgumentException("rules[" + (index - 1) + "] 必须是对象");
            }
            String ruleId = StringUtil.toString(m.get("ruleId"));
            if (ruleId == null || ruleId.isBlank()) {
                ruleId = "R-" + index;
            }
            int order = m.get("order") == null ? index : Integer.parseInt(String.valueOf(m.get("order")).trim());
            String fromZone = StringUtil.toString(m.get("fromZone"));
            String toZone = StringUtil.toString(m.get("toZone"));
            MatchValue src = MatchValue.parse(StringUtil.toString(m.get("src")));
            MatchValue dst = MatchValue.parse(StringUtil.toString(m.get("dst")));
            Protocol protocol = Protocol.parse(StringUtil.toString(m.get("protocol")));
            PortRange ports = PortRange.parse(StringUtil.toString(m.get("ports")));
            String actionText = StringUtil.toString(m.get("action"));
            if (actionText == null || actionText.isBlank()) {
                throw new IllegalArgumentException("规则 " + ruleId + " 缺少 action");
            }
            RuleAction action;
            try {
                action = RuleAction.valueOf(actionText.trim().toUpperCase());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("规则 " + ruleId + " 的 action 不认识：" + actionText);
            }
            rules.add(new FirewallRule(ruleId, order, StringUtil.toString(m.get("name")), fromZone, toZone,
                    src, dst, protocol, ports, action,
                    m.get("enabled") == null || bool(m.get("enabled")),
                    bool(m.get("log"))));
        }
        return new Ruleset(rules, zones, defaultPolicy);
    }

    public static SegmentationPolicy parseSegmentation(Object node) {
        if (node == null) {
            return SegmentationPolicy.empty();
        }
        if (!(node instanceof Map<?, ?> m)) {
            throw new IllegalArgumentException("segmentation 必须是对象");
        }
        List<SegmentationPolicy.Forbidden> forbidden = new ArrayList<>();
        Object fNode = m.get("forbidden");
        if (fNode instanceof List<?> list) {
            for (Object item : list) {
                if (!(item instanceof Map<?, ?> fm)) {
                    throw new IllegalArgumentException("forbidden 的每一项必须是对象");
                }
                forbidden.add(new SegmentationPolicy.Forbidden(StringUtil.toString(fm.get("from")), StringUtil.toString(fm.get("to")),
                        PortRange.parse(StringUtil.toString(fm.get("ports"))), StringUtil.toString(fm.get("reason"))));
            }
        }
        List<SegmentationPolicy.RequiredFlow> required = new ArrayList<>();
        Object rNode = m.get("requiredFlows");
        if (rNode instanceof List<?> list) {
            for (Object item : list) {
                if (!(item instanceof Map<?, ?> rm)) {
                    throw new IllegalArgumentException("requiredFlows 的每一项必须是对象");
                }
                required.add(new SegmentationPolicy.RequiredFlow(StringUtil.toString(rm.get("from")), StringUtil.toString(rm.get("to")),
                        Protocol.parse(StringUtil.toString(rm.get("protocol"))), PortRange.parse(StringUtil.toString(rm.get("ports")))));
            }
        }
        return new SegmentationPolicy(forbidden, required);
    }


    private static boolean bool(Object value) {
        if (value instanceof Boolean b) {
            return b;
        }
        return value != null && ("true".equalsIgnoreCase(String.valueOf(value).trim()) || "1".equals(String.valueOf(value).trim()));
    }
}
