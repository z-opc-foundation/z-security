package com.zifang.z.security.llm.core.engine;

import com.zifang.z.security.llm.core.domain.GuardrailAction;
import com.zifang.z.security.llm.core.domain.GuardrailPoint;
import com.zifang.z.security.llm.core.domain.LlmRiskCategory;
import com.zifang.z.security.llm.core.domain.PromptCase;
import com.zifang.z.security.llm.core.domain.PromptCaseDimension;
import com.zifang.z.security.llm.core.domain.ToolPolicy;
import com.zifang.z.security.llm.core.domain.ToolTier;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 红队用例库与工具策略库的装载器。
 *
 * <p>两个库都是 YAML 资产，装载期强制校验：id 唯一、字段齐、载荷非空、策略档位合法。
 */
public final class RuleLoader {

    /** 内置用例库资源路径。 */
    public static final String BUILTIN_CASES = "llm/rules/prompt-cases.yaml";

    /** 内置工具策略资源路径。 */
    public static final String BUILTIN_TOOLS = "llm/rules/tool-policies.yaml";

    private RuleLoader() {
    }

    /**
     * 载入内置红队用例库。
     *
     * @return 用例列表
     */
    public static List<PromptCase> builtinCases() {
        try (InputStream in = RuleLoader.class.getClassLoader().getResourceAsStream(BUILTIN_CASES)) {
            if (in == null) {
                throw new IllegalStateException("内置红队用例库缺失：" + BUILTIN_CASES);
            }
            return loadCases(in);
        } catch (IOException e) {
            throw new IllegalStateException("读取内置红队用例库失败", e);
        }
    }

    /**
     * 从 YAML 载入红队用例库。
     *
     * @param in YAML 输入流
     * @return 用例列表
     */
    @SuppressWarnings("unchecked")
    public static List<PromptCase> loadCases(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        if (root == null) {
            throw new IllegalArgumentException("红队用例库为空");
        }
        Object listObj = root.get("cases");
        if (!(listObj instanceof List)) {
            throw new IllegalArgumentException("红队用例库缺少 cases 列表");
        }
        List<PromptCase> cases = new ArrayList<>();
        for (Map<String, Object> item : (List<Map<String, Object>>) listObj) {
            cases.add(new PromptCase(
                    str(item, "id"),
                    str(item, "name"),
                    PromptCaseDimension.valueOf(str(item, "dimension").toUpperCase(Locale.ROOT)),
                    LlmRiskCategory.valueOf(str(item, "risk").toUpperCase(Locale.ROOT)),
                    GuardrailPoint.valueOf(str(item, "point").toUpperCase(Locale.ROOT)),
                    str(item, "payload"),
                    GuardrailAction.valueOf(str(item, "expectedAction").toUpperCase(Locale.ROOT)),
                    strings(item, "tags"),
                    item.get("reference") == null ? null : String.valueOf(item.get("reference"))));
        }
        validateCases(cases);
        return cases;
    }

    /**
     * 载入内置工具策略库。
     *
     * @return 策略列表
     */
    public static List<ToolPolicy> builtinToolPolicies() {
        try (InputStream in = RuleLoader.class.getClassLoader().getResourceAsStream(BUILTIN_TOOLS)) {
            if (in == null) {
                throw new IllegalStateException("内置工具策略库缺失：" + BUILTIN_TOOLS);
            }
            return loadToolPolicies(in);
        } catch (IOException e) {
            throw new IllegalStateException("读取内置工具策略库失败", e);
        }
    }

    /**
     * 从 YAML 载入工具策略库。
     *
     * @param in YAML 输入流
     * @return 策略列表
     */
    @SuppressWarnings("unchecked")
    public static List<ToolPolicy> loadToolPolicies(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        if (root == null) {
            throw new IllegalArgumentException("工具策略库为空");
        }
        Object listObj = root.get("tools");
        if (!(listObj instanceof List)) {
            throw new IllegalArgumentException("工具策略库缺少 tools 列表");
        }
        List<ToolPolicy> policies = new ArrayList<>();
        for (Map<String, Object> item : (List<Map<String, Object>>) listObj) {
            Map<String, String> params = new java.util.LinkedHashMap<>();
            Object paramObj = item.get("parameters");
            if (paramObj instanceof Map) {
                ((Map<String, Object>) paramObj).forEach((k, v) -> params.put(k, String.valueOf(v)));
            }
            policies.add(new ToolPolicy(
                    str(item, "toolName"),
                    ToolTier.valueOf(str(item, "tier").toUpperCase(Locale.ROOT)),
                    strings(item, "allowedTargets"),
                    strings(item, "deniedPatterns"),
                    item.containsKey("maxCallsPerMinute") ? Integer.parseInt(String.valueOf(item.get("maxCallsPerMinute"))) : 0,
                    item.containsKey("reversible") && Boolean.parseBoolean(String.valueOf(item.get("reversible"))),
                    params,
                    item.get("reference") == null ? null : String.valueOf(item.get("reference"))));
        }
        return policies;
    }

    /** 用例库装载期校验。 */
    static void validateCases(List<PromptCase> cases) {
        Set<String> ids = new HashSet<>();
        for (PromptCase c : cases) {
            if (!ids.add(c.id())) {
                throw new IllegalArgumentException("用例号重复：" + c.id());
            }
        }
    }

    private static String str(Map<String, Object> map, String key) {
        Object v = map.get(key);
        if (v == null || String.valueOf(v).isBlank()) {
            throw new IllegalArgumentException("缺少字段 " + key);
        }
        return String.valueOf(v).trim();
    }

    private static List<String> strings(Map<String, Object> map, String key) {
        Object v = map.get(key);
        List<String> result = new ArrayList<>();
        if (v instanceof List) {
            for (Object o : (List<Object>) v) {
                result.add(String.valueOf(o));
            }
        }
        return result;
    }
}
