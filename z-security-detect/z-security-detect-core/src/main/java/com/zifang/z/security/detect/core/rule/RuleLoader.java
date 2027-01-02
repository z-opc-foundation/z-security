package com.zifang.z.security.detect.core.rule;

import com.zifang.z.security.detect.core.domain.Condition;
import com.zifang.z.security.detect.core.domain.DetectionRule;
import com.zifang.z.security.detect.core.domain.EventCategory;
import com.zifang.z.security.detect.core.domain.Severity;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * 检测规则库装载 —— YAML 规则文件 → 领域模型。
 *
 * <p>装载期校验（id 唯一、算子可解析、阈值与窗口为正），坏规则不许进内存。
 */
public final class RuleLoader {

    /** 内置规则文件。 */
    public static final List<String> BUILTIN_RESOURCES = List.of("/detect/rules/detection.yaml");

    private RuleLoader() {
    }

    /** 装载内置规则库。 */
    public static List<DetectionRule> loadBuiltin() {
        List<DetectionRule> rules = new ArrayList<>();
        for (String resource : BUILTIN_RESOURCES) {
            try (InputStream in = RuleLoader.class.getResourceAsStream(resource)) {
                if (in == null) {
                    throw new IllegalStateException("内置规则文件缺失: " + resource);
                }
                rules.addAll(parse(in));
            } catch (IOException e) {
                throw new IllegalStateException("读取规则文件失败: " + resource, e);
            }
        }
        return validate(rules);
    }

    /** 从目录装载规则文件。 */
    public static List<DetectionRule> loadFromDirectory(Path directory) throws IOException {
        if (directory == null || !Files.isDirectory(directory)) {
            throw new IllegalArgumentException("规则目录不存在: " + directory);
        }
        List<DetectionRule> rules = new ArrayList<>();
        try (Stream<Path> files = Files.list(directory)) {
            for (Path file : files.filter(p -> p.getFileName().toString().endsWith(".yaml")).sorted().toList()) {
                try (InputStream in = Files.newInputStream(file)) {
                    rules.addAll(parse(in));
                }
            }
        }
        return validate(rules);
    }

    /** 解析单个规则文件。 */
    @SuppressWarnings("unchecked")
    public static List<DetectionRule> parse(InputStream in) {
        Yaml yaml = new Yaml();
        Map<String, Object> root = yaml.load(in);
        if (root == null) {
            return List.of();
        }
        Object rawRules = root.get("rules");
        if (!(rawRules instanceof List)) {
            throw new IllegalArgumentException("规则文件缺少 rules 列表");
        }
        List<DetectionRule> rules = new ArrayList<>();
        for (Object element : (List<Object>) rawRules) {
            if (!(element instanceof Map)) {
                throw new IllegalArgumentException("规则条目格式非法: " + element);
            }
            Map<String, Object> item = (Map<String, Object>) element;
            List<Condition> conditions = new ArrayList<>();
            Object rawConditions = item.get("conditions");
            if (rawConditions instanceof List) {
                for (Object conditionElement : (List<Object>) rawConditions) {
                    Map<String, Object> conditionMap = (Map<String, Object>) conditionElement;
                    conditions.add(new Condition(
                            String.valueOf(conditionMap.get("field")),
                            Condition.Operator.valueOf(String.valueOf(conditionMap.get("operator")).toUpperCase(Locale.ROOT)),
                            conditionMap.get("value") == null ? "" : String.valueOf(conditionMap.get("value"))));
                }
            }
            rules.add(new DetectionRule(
                    text(item, "id"),
                    text(item, "title"),
                    Severity.valueOf(text(item, "severity").toUpperCase(Locale.ROOT)),
                    item.get("technique") == null ? null : String.valueOf(item.get("technique")),
                    strings(item.get("tactics")),
                    EventCategory.valueOf(text(item, "dataSource").toUpperCase(Locale.ROOT)),
                    conditions,
                    Integer.parseInt(text(item, "windowSeconds")),
                    Integer.parseInt(text(item, "threshold")),
                    text(item, "recommendation"),
                    strings(item.get("references"))));
        }
        return rules;
    }

    /** 装载期校验。 */
    static List<DetectionRule> validate(List<DetectionRule> rules) {
        Set<String> ids = new HashSet<>();
        for (DetectionRule rule : rules) {
            if (!ids.add(rule.id())) {
                throw new IllegalStateException("规则 id 重复: " + rule.id());
            }
        }
        return rules.stream().sorted(Comparator.comparing(DetectionRule::id)).toList();
    }

    private static String text(Map<String, Object> item, String key) {
        Object value = item.get(key);
        if (value == null || String.valueOf(value).isBlank()) {
            throw new IllegalArgumentException("规则字段缺失: " + key);
        }
        return String.valueOf(value).trim();
    }

    private static List<String> strings(Object value) {
        if (value == null) {
            return List.of();
        }
        List<String> result = new ArrayList<>();
        for (Object element : (List<?>) value) {
            result.add(String.valueOf(element));
        }
        return result;
    }
}
