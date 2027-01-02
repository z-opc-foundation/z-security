package com.zifang.z.security.response.core.rule;

import com.zifang.z.security.response.core.domain.Playbook;
import com.zifang.z.security.response.core.domain.ResponseAction;
import com.zifang.z.security.response.core.domain.ResponseActionType;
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
 * 剧本库装载 —— YAML 剧本文件 → 领域模型。
 *
 * <p>装载期校验：剧本号唯一、动作号在剧本内唯一、动作类型可解析、每个动作必须带对象。
 */
public final class PlaybookLoader {

    /** 内置剧本文件。 */
    public static final List<String> BUILTIN_RESOURCES = List.of("/response/playbooks/playbooks.yaml");

    private PlaybookLoader() {
    }

    /** 装载内置剧本库。 */
    public static List<Playbook> loadBuiltin() {
        List<Playbook> playbooks = new ArrayList<>();
        for (String resource : BUILTIN_RESOURCES) {
            try (InputStream in = PlaybookLoader.class.getResourceAsStream(resource)) {
                if (in == null) {
                    throw new IllegalStateException("内置剧本文件缺失: " + resource);
                }
                playbooks.addAll(parse(in));
            } catch (IOException e) {
                throw new IllegalStateException("读取剧本文件失败: " + resource, e);
            }
        }
        return validate(playbooks);
    }

    /** 从目录装载剧本文件。 */
    public static List<Playbook> loadFromDirectory(Path directory) throws IOException {
        if (directory == null || !Files.isDirectory(directory)) {
            throw new IllegalArgumentException("剧本目录不存在: " + directory);
        }
        List<Playbook> playbooks = new ArrayList<>();
        try (Stream<Path> files = Files.list(directory)) {
            for (Path file : files.filter(p -> p.getFileName().toString().endsWith(".yaml")).sorted().toList()) {
                try (InputStream in = Files.newInputStream(file)) {
                    playbooks.addAll(parse(in));
                }
            }
        }
        return validate(playbooks);
    }

    /** 解析单个剧本文件。 */
    @SuppressWarnings("unchecked")
    public static List<Playbook> parse(InputStream in) {
        Yaml yaml = new Yaml();
        Map<String, Object> root = yaml.load(in);
        if (root == null) {
            return List.of();
        }
        Object rawPlaybooks = root.get("playbooks");
        if (!(rawPlaybooks instanceof List)) {
            throw new IllegalArgumentException("剧本文件缺少 playbooks 列表");
        }
        List<Playbook> playbooks = new ArrayList<>();
        for (Object element : (List<Object>) rawPlaybooks) {
            Map<String, Object> item = (Map<String, Object>) element;
            List<ResponseAction> steps = new ArrayList<>();
            Object rawSteps = item.get("steps");
            if (rawSteps instanceof List) {
                for (Object stepElement : (List<Object>) rawSteps) {
                    Map<String, Object> step = (Map<String, Object>) stepElement;
                    steps.add(new ResponseAction(
                            text(step, "id"),
                            ResponseActionType.valueOf(text(step, "type").toUpperCase(Locale.ROOT)),
                            text(step, "target"),
                            stringMap(step.get("parameters")),
                            Boolean.parseBoolean(String.valueOf(step.getOrDefault("requireApproval", "false"))),
                            Boolean.parseBoolean(String.valueOf(step.getOrDefault("reversible", "false")))));
                }
            }
            playbooks.add(new Playbook(
                    text(item, "id"),
                    text(item, "title"),
                    item.get("description") == null ? "" : String.valueOf(item.get("description")),
                    steps,
                    stringList(item.get("references"))));
        }
        return playbooks;
    }

    /** 装载期校验。 */
    static List<Playbook> validate(List<Playbook> playbooks) {
        Set<String> ids = new HashSet<>();
        for (Playbook playbook : playbooks) {
            if (!ids.add(playbook.id())) {
                throw new IllegalStateException("剧本号重复: " + playbook.id());
            }
            Set<String> actionIds = new HashSet<>();
            for (ResponseAction action : playbook.steps()) {
                if (!actionIds.add(action.id())) {
                    throw new IllegalStateException("剧本内动作号重复: " + playbook.id() + "/" + action.id());
                }
            }
        }
        return playbooks.stream().sorted(Comparator.comparing(Playbook::id)).toList();
    }

    private static String text(Map<String, Object> item, String key) {
        Object value = item.get(key);
        if (value == null || String.valueOf(value).isBlank()) {
            throw new IllegalArgumentException("剧本字段缺失: " + key);
        }
        return String.valueOf(value).trim();
    }

    private static Map<String, String> stringMap(Object value) {
        Map<String, String> map = new java.util.LinkedHashMap<>();
        if (value instanceof Map) {
            ((Map<?, ?>) value).forEach((key, item) -> map.put(String.valueOf(key), String.valueOf(item)));
        }
        return map;
    }

    private static List<String> stringList(Object value) {
        List<String> result = new ArrayList<>();
        if (value instanceof List) {
            for (Object element : (List<?>) value) {
                result.add(String.valueOf(element));
            }
        }
        return result;
    }
}
