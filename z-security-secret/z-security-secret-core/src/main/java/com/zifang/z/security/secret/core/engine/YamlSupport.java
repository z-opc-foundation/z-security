package com.zifang.z.security.secret.core.engine;

import com.zifang.z.security.secret.core.domain.SecretRule;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import com.zifang.util.core.lang.StringUtil;
import com.zifang.util.core.lang.MapUtil;

/**
 * 规则 DSL 装载 —— 规则是数据（YAML），不是代码。
 */
final class YamlSupport {

    private YamlSupport() {
    }

    static List<SecretRule> loadRules(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        if (root == null) {
            return List.of();
        }
        Object rawRules = root.get("rules");
        if (!(rawRules instanceof List<?> list)) {
            throw new IllegalArgumentException("规则文件缺少 rules 列表");
        }
        List<SecretRule> out = new ArrayList<>();
        for (Object element : list) {
            if (!(element instanceof Map<?, ?> raw)) {
                throw new IllegalArgumentException("规则条目必须是对象");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> item = (Map<String, Object>) raw;
            String ruleId = str(item, "ruleId");
            if (ruleId == null || ruleId.isBlank()) {
                throw new IllegalArgumentException("规则缺少 ruleId");
            }
            out.add(new SecretRule(
                    ruleId,
                    str(item, "name"),
                    parseEnum(com.zifang.z.security.secret.core.domain.SecretKind.class, item.get("kind"), ruleId),
                    parseEnum(com.zifang.z.security.secret.core.domain.Severity.class, item.get("severity"), ruleId),
                    str(item, "pattern"),
                    dbl(item, "entropyThreshold"),
                    integer(item, "minLength"),
                    bool(item, "enabled", true),
                    MapUtil.parseStringList(item, "allowlistPatterns", ruleId + " 的 allowlistPatterns")));
        }
        return List.copyOf(out);
    }

    private static String str(Map<String, Object> item, String key) {
        return StringUtil.toString(item.get(key));
    }

    private static Double dbl(Map<String, Object> item, String key) {
        Object v = item.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof Number n) {
            return n.doubleValue();
        }
        try {
            return Double.parseDouble(String.valueOf(v).trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " 必须是数字: " + v);
        }
    }

    private static Integer integer(Map<String, Object> item, String key) {
        Object v = item.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof Number n) {
            return n.intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(v).trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " 必须是整数: " + v);
        }
    }

    private static boolean bool(Map<String, Object> item, String key, boolean defaultValue) {
        Object v = item.get(key);
        if (v == null) {
            return defaultValue;
        }
        if (v instanceof Boolean b) {
            return b;
        }
        return Boolean.parseBoolean(String.valueOf(v).trim());
    }

    private static <E extends Enum<E>> E parseEnum(Class<E> type, Object raw, String ruleId) {
        if (raw == null) {
            throw new IllegalArgumentException("规则 " + ruleId + " 缺少 " + type.getSimpleName());
        }
        try {
            return Enum.valueOf(type, String.valueOf(raw).trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("规则 " + ruleId + " 的 " + type.getSimpleName()
                    + " 非法取值: " + raw);
        }
    }


    static InputStream openResource(String resource) {
        InputStream in = YamlSupport.class.getClassLoader().getResourceAsStream(resource);
        if (in == null) {
            throw new IllegalStateException("内置资源缺失: " + resource);
        }
        return in;
    }

    static RuntimeException wrapIo(String message, IOException e) {
        return new UncheckedIOException(message, e);
    }
}
