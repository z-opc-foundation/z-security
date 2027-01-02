package com.zifang.z.security.cloud.core.engine;

import com.zifang.util.core.lang.StringUtil;

import com.zifang.z.security.cloud.core.domain.CloudProvider;
import com.zifang.z.security.cloud.core.domain.CloudResource;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;
import com.zifang.z.security.cloud.core.domain.Direction;
import com.zifang.z.security.cloud.core.domain.IamPolicy;
import com.zifang.z.security.cloud.core.domain.IamPrincipal;
import com.zifang.z.security.cloud.core.domain.PrincipalType;
import com.zifang.z.security.cloud.core.domain.ResourceType;
import com.zifang.z.security.cloud.core.domain.RuleAction;
import com.zifang.z.security.cloud.core.domain.SecurityGroup;
import com.zifang.z.security.cloud.core.domain.SecurityGroupRule;
import org.yaml.snakeyaml.Yaml;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 云资源快照解析器（YAML 走 snakeyaml；JSON 由 web 层转 Map 后共用）。
 *
 * <p><b>合法输入校验</b>：顶层不是对象、缺 resources 数组、资源缺 id/type、id 重复、非法枚举值、
 * 非法 CIDR、非法端口、policies/ingress 结构不对 ⇒ 一律抛 {@link IllegalArgumentException}
 * （web 层转 400），<b>不静默跳过坏数据</b>。
 *
 * <p><b>缺字段 ≠ 非法</b>：可选属性缺失留 null，由引擎判 UNKNOWN；数值类属性不可解析也留 null
 * （UNKNOWN），但端口 / CIDR 这类结构性字段不合法直接拒绝。
 */
public final class CloudSpecParser {

    private CloudSpecParser() {
    }

    /**
     * 读取 YAML 并返回顶层 Map。
     *
     * @param in YAML 输入流
     * @return 顶层 Map
     */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> loadYaml(InputStream in) {
        Object loaded;
        try {
            loaded = new Yaml().load(in);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("YAML 解析失败: " + firstLine(e.getMessage()));
        }
        if (!(loaded instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("YAML 顶层必须是对象（含 resources 数组）");
        }
        return (Map<String, Object>) map;
    }

    /** 读取 YAML 文本（测试 / 内嵌样例用）。 */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> loadYaml(String yamlText) {
        Object loaded;
        try {
            loaded = new Yaml().load(yamlText);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("YAML 解析失败: " + firstLine(e.getMessage()));
        }
        if (!(loaded instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("YAML 顶层必须是对象（含 resources 数组）");
        }
        return (Map<String, Object>) map;
    }

    /**
     * 解析快照（顶层含 resources；可选 provider/accountId/capturedAt/usage/attributes）。
     *
     * @param root 顶层 Map
     * @return 快照
     */
    public static CloudSnapshot parseSnapshot(Map<String, Object> root) {
        if (root == null) {
            throw new IllegalArgumentException("快照不能为空");
        }
        Object resourcesNode = root.get("resources");
        if (!(resourcesNode instanceof List<?> rows)) {
            throw new IllegalArgumentException("快照必须包含 resources 数组");
        }
        CloudProvider provider = CloudProvider.parse(StringUtil.toString(root.get("provider")));
        String accountId = StringUtil.toString(root.get("accountId"));
        String capturedAt = StringUtil.toString(root.get("capturedAt"));
        List<CloudResource> resources = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        int index = 0;
        for (Object element : rows) {
            if (!(element instanceof Map<?, ?> row)) {
                throw new IllegalArgumentException("resources[" + index + "] 必须是对象");
            }
            CloudResource resource = parseResource(row, provider, accountId, index);
            if (!seen.add(resource.id())) {
                throw new IllegalArgumentException("资源 id 重复: " + resource.id());
            }
            resources.add(resource);
            index++;
        }
        Map<String, Object> attributes = optionalMap(root.get("attributes"), "attributes");
        Map<String, List<String>> usage = Map.of();
        boolean usagePresent = false;
        if (root.containsKey("usage") && root.get("usage") != null) {
            usage = parseUsage(root.get("usage"));
            usagePresent = true;
        }
        return new CloudSnapshot(provider, accountId, capturedAt, resources, usage, usagePresent, attributes);
    }

    /**
     * 解析调用记录（principalId → 动作列表）；支持 {@code {principal: {actions: [...]}}}
     * 或 {@code {principal: [...]}} 两种写法。
     *
     * @param node usage 节点
     * @return 不可变映射（保持顺序）
     */
    public static Map<String, List<String>> parseUsage(Object node) {
        if (node == null) {
            throw new IllegalArgumentException("usage 不能为空（要省略请不传该字段）");
        }
        if (!(node instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("usage 必须是对象（principalId → 动作列表）");
        }
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            String principalId = StringUtil.trim(StringUtil.toString(e.getKey()));
            if (principalId == null || principalId.isEmpty()) {
                throw new IllegalArgumentException("usage 的 principalId 不能为空");
            }
            Object value = e.getValue();
            Object actionsNode = value;
            if (value instanceof Map<?, ?> vm) {
                actionsNode = vm.get("actions");
            }
            if (!(actionsNode instanceof List<?> list)) {
                throw new IllegalArgumentException("usage." + principalId + " 必须是动作数组（或 {actions:[...]}）");
            }
            List<String> actions = new ArrayList<>();
            for (Object a : list) {
                if (!(a instanceof String s) || s.isBlank()) {
                    throw new IllegalArgumentException("usage." + principalId + " 的动作必须是非空字符串");
                }
                actions.add(s.trim());
            }
            out.put(principalId, actions);
        }
        return out;
    }

    /**
     * 把 IAM 资源解析为 {@link IamPrincipal}（type 必须为 IAM）。
     *
     * @param resource IAM 资源
     * @return 主体
     */
    public static IamPrincipal parsePrincipal(CloudResource resource) {
        Map<String, Object> a = resource.attributes();
        PrincipalType type = PrincipalType.parseNullable(StringUtil.toString(a.get("principalType")));
        Boolean mfa = nullableBool(a.get("mfaEnabled"));
        Integer keyAge = nullableInt(a.get("accessKeyAgeDays"));
        boolean policiesDeclared = a.containsKey("policies") && a.get("policies") != null;
        List<IamPolicy> policies = new ArrayList<>();
        if (policiesDeclared) {
            Object pNode = a.get("policies");
            if (!(pNode instanceof List<?> list)) {
                throw new IllegalArgumentException("资源 " + resource.id() + " 的 policies 必须是数组");
            }
            int i = 0;
            for (Object p : list) {
                if (!(p instanceof Map<?, ?> pm)) {
                    throw new IllegalArgumentException("资源 " + resource.id() + " 的 policies[" + i + "] 必须是对象");
                }
                String name = StringUtil.toString(pm.get("name"));
                List<String> actions = stringList(pm.get("actions"), "policies[" + i + "].actions", resource.id());
                List<String> resources = pm.get("resources") == null
                        ? List.of() : stringList(pm.get("resources"), "policies[" + i + "].resources", resource.id());
                policies.add(new IamPolicy(name, actions, resources));
                i++;
            }
        }
        return new IamPrincipal(
                resource.id(), type, mfa, keyAge, policies, policiesDeclared,
                StringUtil.toString(a.get("trustPrincipal")), nullableBool(a.get("assumeFromAny")),
                nullableInt(a.get("lastUsedDaysAgo")));
    }

    /**
     * 把 NETWORK 资源解析为 {@link SecurityGroup}（attributes.kind=SECURITY_GROUP，读 ingress 规则）。
     *
     * @param resource NETWORK 资源
     * @return 安全组
     */
    public static SecurityGroup parseSecurityGroup(CloudResource resource) {
        Map<String, Object> a = resource.attributes();
        Object rulesNode = a.get("ingress");
        List<SecurityGroupRule> rules = new ArrayList<>();
        if (rulesNode != null) {
            if (!(rulesNode instanceof List<?> list)) {
                throw new IllegalArgumentException("安全组 " + resource.id() + " 的 ingress 必须是数组");
            }
            int i = 0;
            for (Object r : list) {
                if (!(r instanceof Map<?, ?> rm)) {
                    throw new IllegalArgumentException("安全组 " + resource.id() + " 的 ingress[" + i + "] 必须是对象");
                }
                rules.add(parseRule(rm, resource.id(), i));
                i++;
            }
        }
        return new SecurityGroup(resource.id(), rules);
    }

    private static SecurityGroupRule parseRule(Map<?, ?> rm, String sgId, int index) {
        String where = "安全组 " + sgId + " 的 ingress[" + index + "]";
        Direction direction = Direction.parse(StringUtil.toString(rm.get("direction")));
        String protocol = StringUtil.toString(rm.get("protocol"));
        protocol = protocol == null || protocol.isBlank() ? "tcp" : protocol.trim().toLowerCase();
        int portFrom = strictPort(rm.get("portFrom"), where + ".portFrom");
        int portTo = strictPort(rm.get("portTo"), where + ".portTo");
        if (portFrom != -1 && portTo != -1 && portFrom > portTo) {
            throw new IllegalArgumentException(where + " 端口范围不合法: " + portFrom + " > " + portTo);
        }
        String cidr = StringUtil.toString(rm.get("cidr"));
        if (cidr == null || cidr.isBlank()) {
            throw new IllegalArgumentException(where + " 缺少 cidr");
        }
        validateCidr(cidr.trim(), where);
        RuleAction action = RuleAction.parse(StringUtil.toString(rm.get("action")));
        return new SecurityGroupRule(direction, protocol, portFrom, portTo, cidr.trim(), action);
    }

    /** 校验 IPv4 CIDR（x.x.x.x/n，0≤n≤32）；非法抛 IllegalArgumentException。 */
    public static void validateCidr(String cidr, String where) {
        int slash = cidr.indexOf('/');
        if (slash <= 0 || slash != cidr.lastIndexOf('/')) {
            throw new IllegalArgumentException(where + " 非法 CIDR: " + cidr);
        }
        String ip = cidr.substring(0, slash);
        String prefixText = cidr.substring(slash + 1);
        String[] octets = ip.split("\\.", -1);
        if (octets.length != 4) {
            throw new IllegalArgumentException(where + " 非法 CIDR: " + cidr);
        }
        for (String octet : octets) {
            int v;
            try {
                v = Integer.parseInt(octet);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(where + " 非法 CIDR: " + cidr);
            }
            if (v < 0 || v > 255 || octet.startsWith("+") || octet.startsWith("-")) {
                throw new IllegalArgumentException(where + " 非法 CIDR: " + cidr);
            }
        }
        int prefix;
        try {
            prefix = Integer.parseInt(prefixText);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(where + " 非法 CIDR: " + cidr);
        }
        if (prefix < 0 || prefix > 32) {
            throw new IllegalArgumentException(where + " 非法 CIDR 前缀长度: " + cidr);
        }
    }

    private static CloudResource parseResource(Map<?, ?> row, CloudProvider defaultProvider, String defaultAccount,
                                               int index) {
        String id = StringUtil.toString(row.get("id"));
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("resources[" + index + "] 缺少 id");
        }
        id = id.trim();
        ResourceType type = ResourceType.parse(StringUtil.toString(row.get("type")));
        CloudProvider provider = row.get("provider") == null
                ? defaultProvider : CloudProvider.parse(StringUtil.toString(row.get("provider")));
        String accountId = row.get("accountId") == null ? defaultAccount : StringUtil.toString(row.get("accountId"));
        String region = StringUtil.toString(row.get("region"));
        String name = StringUtil.toString(row.get("name"));
        Map<String, Object> attributes = optionalMap(row.get("attributes"), "资源 " + id + " 的 attributes");
        Map<String, String> tags = new LinkedHashMap<>();
        Object tagsNode = row.get("tags");
        if (tagsNode != null) {
            if (!(tagsNode instanceof Map<?, ?> tm)) {
                throw new IllegalArgumentException("资源 " + id + " 的 tags 必须是对象");
            }
            for (Map.Entry<?, ?> e : tm.entrySet()) {
                tags.put(String.valueOf(e.getKey()), e.getValue() == null ? null : String.valueOf(e.getValue()));
            }
        }
        // 结构性预校验：IAM 的 policies / NETWORK 安全组的 ingress 结构不对 ⇒ 立刻抛（比引擎深处再报更清晰）
        CloudResource resource = new CloudResource(id, provider, accountId, type, region, name, attributes, tags);
        if (type == ResourceType.IAM) {
            parsePrincipal(resource);
        } else if (type == ResourceType.NETWORK && "SECURITY_GROUP".equalsIgnoreCase(StringUtil.toString(attributes.get("kind")))) {
            parseSecurityGroup(resource);
        }
        return resource;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> optionalMap(Object node, String what) {
        if (node == null) {
            return Map.of();
        }
        if (!(node instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException(what + " 必须是对象");
        }
        return (Map<String, Object>) map;
    }

    private static List<String> stringList(Object node, String field, String resourceId) {
        if (node == null) {
            return List.of();
        }
        if (!(node instanceof List<?> list)) {
            throw new IllegalArgumentException("资源 " + resourceId + " 的 " + field + " 必须是数组");
        }
        List<String> out = new ArrayList<>();
        for (Object v : list) {
            if (v == null) {
                out.add(null);
            } else if (v instanceof String s) {
                out.add(s.trim());
            } else {
                throw new IllegalArgumentException("资源 " + resourceId + " 的 " + field + " 元素必须是字符串: " + v);
            }
        }
        return out;
    }

    private static int strictPort(Object value, String field) {
        if (value == null) {
            return -1;
        }
        int port;
        if (value instanceof Number n) {
            if (n.doubleValue() != Math.rint(n.doubleValue())) {
                throw new IllegalArgumentException(field + " 必须是整数端口: " + value);
            }
            port = n.intValue();
        } else {
            String s = String.valueOf(value).trim();
            if (s.isEmpty()) {
                return -1;
            }
            try {
                port = Integer.parseInt(s);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(field + " 必须是整数端口: " + value);
            }
        }
        if (port != -1 && (port < 0 || port > 65535)) {
            throw new IllegalArgumentException(field + " 端口越界（0..65535，或 -1 表示全部）: " + port);
        }
        return port;
    }


    static Boolean nullableBool(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Boolean b) {
            return b;
        }
        String s = String.valueOf(value).trim().toLowerCase();
        if ("true".equals(s)) {
            return Boolean.TRUE;
        }
        if ("false".equals(s)) {
            return Boolean.FALSE;
        }
        return null;
    }

    static Integer nullableInt(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Number n) {
            return n.intValue();
        }
        String s = String.valueOf(value).trim();
        if (s.isEmpty()) {
            return null;
        }
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String firstLine(String message) {
        if (message == null) {
            return "未知错误";
        }
        int nl = message.indexOf('\n');
        return nl > 0 ? message.substring(0, nl) : message;
    }
}
