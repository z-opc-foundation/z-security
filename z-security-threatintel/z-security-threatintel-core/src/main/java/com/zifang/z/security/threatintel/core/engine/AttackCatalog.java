package com.zifang.z.security.threatintel.core.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.threatintel.core.domain.AttackTechnique;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * ATT&CK 技术目录 —— 把「技术号 → 战术 / 取数来源」变成可查的元数据。
 *
 * <p>用途：把检测告警或狩猎命中**映射到技术号**，让处置有依据、
 * 让复盘能说清「对方用了哪招」。目录本身不判定，只做元数据映射。
 */
public final class AttackCatalog {

    /** 内置目录资源路径。 */
    public static final String BUILTIN_RESOURCE = "attack/attack-techniques.json";

    private final Map<String, AttackTechnique> techniques;

    private AttackCatalog(Map<String, AttackTechnique> techniques) {
        this.techniques = Collections.unmodifiableMap(techniques);
    }

    /** 用给定条目建目录。 */
    public static AttackCatalog of(List<AttackTechnique> techniques) {
        Map<String, AttackTechnique> map = new LinkedHashMap<>();
        for (AttackTechnique technique : techniques) {
            map.put(technique.id(), technique);
        }
        return new AttackCatalog(map);
    }

    /**
     * 载入内置目录（classpath 资源）。
     *
     * @return 内置目录
     */
    public static AttackCatalog builtin() {
        try (InputStream in = AttackCatalog.class.getClassLoader().getResourceAsStream(BUILTIN_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("内置 ATT&CK 目录缺失：" + BUILTIN_RESOURCE);
            }
            return fromJson(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取内置 ATT&CK 目录失败", e);
        }
    }

    /**
     * 从 JSON 数组载入目录。
     *
     * @param in JSON 输入流
     * @return 目录
     */
    public static AttackCatalog fromJson(InputStream in) {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode root;
        try {
            root = mapper.readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException("ATT&CK 目录 JSON 解析失败", e);
        }
        if (root == null || !root.isArray()) {
            throw new IllegalArgumentException("ATT&CK 目录顶层必须是数组");
        }
        List<AttackTechnique> list = new ArrayList<>();
        for (JsonNode node : root) {
            list.add(new AttackTechnique(
                    text(node, "id"),
                    text(node, "name"),
                    strings(node, "tactics"),
                    strings(node, "platforms"),
                    strings(node, "dataSources"),
                    node.has("description") ? node.get("description").asText() : "",
                    strings(node, "references")));
        }
        return of(list);
    }

    /**
     * 按技术号查。
     *
     * @param id 技术号
     * @return 技术条目
     */
    public Optional<AttackTechnique> get(String id) {
        if (id == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(techniques.get(id.trim().toUpperCase(Locale.ROOT)));
    }

    /**
     * 按战术查（如 Execution、Credential Access）。
     *
     * @param tactic 战术名
     * @return 技术列表
     */
    public List<AttackTechnique> byTactic(String tactic) {
        if (tactic == null || tactic.isBlank()) {
            return List.of();
        }
        return techniques.values().stream()
                .filter(t -> t.tactics().stream().anyMatch(x -> x.equalsIgnoreCase(tactic)))
                .toList();
    }

    /** 按终端事件类别查适用技术（dataSources 匹配）。 */
    public List<AttackTechnique> byDataSource(String category) {
        if (category == null || category.isBlank()) {
            return List.of();
        }
        return techniques.values().stream()
                .filter(t -> t.dataSources().stream().anyMatch(x -> x.equalsIgnoreCase(category)))
                .toList();
    }

    /** 目录条数。 */
    public int size() {
        return techniques.size();
    }

    /** 全部技术。 */
    public List<AttackTechnique> all() {
        return List.copyOf(techniques.values());
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || value.asText().isBlank()) {
            throw new IllegalArgumentException("缺少字段 " + field);
        }
        return value.asText().trim();
    }

    private static List<String> strings(JsonNode node, String field) {
        List<String> result = new ArrayList<>();
        JsonNode array = node.get(field);
        if (array != null && array.isArray()) {
            array.forEach(item -> result.add(item.asText()));
        }
        return result;
    }
}
