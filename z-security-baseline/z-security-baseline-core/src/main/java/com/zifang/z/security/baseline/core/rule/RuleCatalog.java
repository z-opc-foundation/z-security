package com.zifang.z.security.baseline.core.rule;

import com.zifang.z.security.baseline.core.domain.BaselineRule;
import com.zifang.z.security.baseline.core.domain.CheckKind;
import com.zifang.z.security.baseline.core.domain.OsFamily;
import com.zifang.z.security.baseline.core.domain.Severity;
import com.zifang.z.security.baseline.core.expectation.Expectation;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * 规则库装载 —— YAML 规则文件 → 领域模型。
 *
 * <p>装载期就做校验（id 唯一、期望判定式可解析），**坏规则不许进内存**：宁可在装载时炸，
 * 也不要让一条写错的规则在扫描时静悄悄判成「合规」。
 */
public final class RuleCatalog {

    /** 内置规则文件（classpath 根目录）。显式列举，不依赖 classpath 目录扫描。 */
    public static final List<String> BUILTIN_RESOURCES = List.of(
            "/baseline/rules/linux.yaml",
            "/baseline/rules/macos.yaml",
            "/baseline/rules/windows.yaml");

    private RuleCatalog() {
    }

    /** 装载内置规则库（三个 OS 文件合并）。 */
    public static List<BaselineRule> loadBuiltin() {
        List<BaselineRule> rules = new ArrayList<>();
        for (String resource : BUILTIN_RESOURCES) {
            try (InputStream in = RuleCatalog.class.getResourceAsStream(resource)) {
                if (in == null) {
                    throw new IllegalStateException("内置规则文件缺失: " + resource);
                }
                rules.addAll(parse(in));
            } catch (IOException e) {
                throw new IllegalStateException("读取内置规则文件失败: " + resource, e);
            }
        }
        return validate(rules);
    }

    /** 从目录装载规则文件（扩展规则目录：*.yaml）。 */
    public static List<BaselineRule> loadFromDirectory(Path directory) throws IOException {
        if (directory == null || !Files.isDirectory(directory)) {
            throw new IllegalArgumentException("规则目录不存在: " + directory);
        }
        List<BaselineRule> rules = new ArrayList<>();
        try (Stream<Path> files = Files.list(directory)) {
            for (Path file : files.filter(p -> p.getFileName().toString().endsWith(".yaml")).sorted().toList()) {
                try (InputStream in = Files.newInputStream(file)) {
                    rules.addAll(parse(in));
                }
            }
        }
        return validate(rules);
    }

    /** 解析单个 YAML 规则文件。 */
    @SuppressWarnings("unchecked")
    public static List<BaselineRule> parse(InputStream in) {
        Yaml yaml = new Yaml();
        Map<String, Object> root = yaml.load(in);
        if (root == null) {
            return List.of();
        }
        Object rawRules = root.get("rules");
        if (!(rawRules instanceof List)) {
            throw new IllegalArgumentException("规则文件缺少 rules 列表");
        }
        List<BaselineRule> rules = new ArrayList<>();
        for (Object element : (List<Object>) rawRules) {
            if (!(element instanceof Map)) {
                throw new IllegalArgumentException("规则条目格式非法: " + element);
            }
            Map<String, Object> item = (Map<String, Object>) element;
            rules.add(new BaselineRule(
                    text(item, "id"),
                    text(item, "title"),
                    OsFamily.fromKey(text(item, "os")),
                    Severity.valueOf(text(item, "severity").toUpperCase(java.util.Locale.ROOT)),
                    text(item, "category"),
                    CheckKind.valueOf(text(item, "kind").toUpperCase(java.util.Locale.ROOT)),
                    text(item, "target"),
                    text(item, "expect"),
                    text(item, "remediation"),
                    strings(item.get("references"))));
        }
        return rules;
    }

    /** 装载期校验：id 唯一 + 判定式可解析。 */
    static List<BaselineRule> validate(List<BaselineRule> rules) {
        Set<String> ids = new HashSet<>();
        for (BaselineRule rule : rules) {
            if (!ids.add(rule.id())) {
                throw new IllegalStateException("规则 id 重复: " + rule.id());
            }
            try {
                Expectation.parse(rule.expect());
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("规则判定式非法: " + rule.id() + " → " + rule.expect(), e);
            }
        }
        return rules.stream().sorted(Comparator.comparing(BaselineRule::id)).toList();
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
