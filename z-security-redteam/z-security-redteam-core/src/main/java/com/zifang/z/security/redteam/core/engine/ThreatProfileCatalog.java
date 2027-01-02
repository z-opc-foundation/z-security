package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.AttackTechnique;
import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;
import com.zifang.z.security.redteam.core.domain.ThreatProfile;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import com.zifang.util.core.lang.StringUtil;
import com.zifang.util.core.lang.MapUtil;

/**
 * 威胁画像库 —— 画像、假设、ATT&CK 技术条目的 YAML 装载。
 *
 * <p>装载期校验：号唯一、技术号在技术表里存在、假设引用的画像存在。
 * 坏数据不许进内存——画像错了，后面整条覆盖度推导都是错的。
 */
public final class ThreatProfileCatalog {

    /** 内置资源路径。 */
    public static final String BUILTIN_RESOURCE = "redteam/profiles/threat-profiles.yaml";

    private final Map<String, ThreatProfile> profiles;
    private final Map<String, ThreatHypothesis> hypotheses;
    private final Map<String, AttackTechnique> techniques;

    private ThreatProfileCatalog(Map<String, ThreatProfile> profiles,
                                 Map<String, ThreatHypothesis> hypotheses,
                                 Map<String, AttackTechnique> techniques) {
        this.profiles = Collections.unmodifiableMap(profiles);
        this.hypotheses = Collections.unmodifiableMap(hypotheses);
        this.techniques = Collections.unmodifiableMap(techniques);
    }

    /**
     * 载入内置画像库。
     *
     * @return 画像库
     */
    public static ThreatProfileCatalog builtin() {
        try (InputStream in = ThreatProfileCatalog.class.getClassLoader().getResourceAsStream(BUILTIN_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("内置威胁画像库缺失: " + BUILTIN_RESOURCE);
            }
            return fromYaml(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取内置威胁画像库失败", e);
        }
    }

    /**
     * 从 YAML 载入画像库。
     *
     * @param in YAML 输入流
     * @return 画像库
     */
    @SuppressWarnings("unchecked")
    public static ThreatProfileCatalog fromYaml(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        if (root == null) {
            root = Map.of();
        }

        Map<String, AttackTechnique> techniques = new LinkedHashMap<>();
        for (Map<String, Object> item: listOf(root, "techniques")) {
            AttackTechnique t = new AttackTechnique(
                    str(item, "id"),
                    str(item, "name"),
                    MapUtil.parseStringList(item, "tactics"),
                    MapUtil.parseStringList(item, "dataSources"),
                    bool(item, "critical"));
            if (techniques.put(t.id(), t) != null) {
                throw new IllegalArgumentException("技术号重复: " + t.id());
            }
        }

        Map<String, ThreatProfile> profiles = new LinkedHashMap<>();
        for (Map<String, Object> item: listOf(root, "profiles")) {
            ThreatProfile p = new ThreatProfile(
                    str(item, "id"),
                    str(item, "name"),
                    str(item, "description"),
                    str(item, "motivation"),
                    MapUtil.parseStringList(item, "typicalTactics"),
                    MapUtil.parseStringList(item, "techniqueIds"),
                    intOf(item, "priority", 5));
            if (profiles.put(p.id(), p) != null) {
                throw new IllegalArgumentException("画像号重复: " + p.id());
            }
            for (String techniqueId : p.techniqueIds()) {
                if (!techniques.containsKey(techniqueId)) {
                    throw new IllegalArgumentException("画像 " + p.id() + " 引用了未登记的技术: " + techniqueId);
                }
            }
        }

        Map<String, ThreatHypothesis> hypotheses = new LinkedHashMap<>();
        for (Map<String, Object> item: listOf(root, "hypotheses")) {
            ThreatHypothesis h = new ThreatHypothesis(
                    str(item, "id"),
                    str(item, "name"),
                    str(item, "profileId"),
                    str(item, "description"),
                    MapUtil.parseStringList(item, "techniqueIds"),
                    MapUtil.parseStringList(item, "expectedSignals"),
                    MapUtil.parseStringList(item, "validationCriteria"),
                    intOf(item, "priority", 5));
            if (hypotheses.put(h.id(), h) != null) {
                throw new IllegalArgumentException("假设号重复: " + h.id());
            }
            if (!profiles.containsKey(h.profileId())) {
                throw new IllegalArgumentException("假设 " + h.id() + " 引用了不存在的画像: " + h.profileId());
            }
            for (String techniqueId : h.techniqueIds()) {
                if (!techniques.containsKey(techniqueId)) {
                    throw new IllegalArgumentException("假设 " + h.id() + " 引用了未登记的技术: " + techniqueId);
                }
            }
        }

        return new ThreatProfileCatalog(profiles, hypotheses, techniques);
    }

    /** 全部画像。 */
    public List<ThreatProfile> profiles() {
        return List.copyOf(profiles.values());
    }

    /** 全部假设。 */
    public List<ThreatHypothesis> hypotheses() {
        return List.copyOf(hypotheses.values());
    }

    /** 全部技术条目。 */
    public List<AttackTechnique> techniques() {
        return List.copyOf(techniques.values());
    }

    /** 按号取画像。 */
    public Optional<ThreatProfile> profile(String id) {
        return Optional.ofNullable(profiles.get(id));
    }

    /** 按号取假设。 */
    public Optional<ThreatHypothesis> hypothesis(String id) {
        return Optional.ofNullable(hypotheses.get(id));
    }

    /** 按号取技术条目。 */
    public Optional<AttackTechnique> technique(String id) {
        return Optional.ofNullable(techniques.get(id));
    }

    /** 画像数。 */
    public int profileCount() {
        return profiles.size();
    }

    /** 假设数。 */
    public int hypothesisCount() {
        return hypotheses.size();
    }

    /** 技术条目数。 */
    public int techniqueCount() {
        return techniques.size();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> listOf(Map<String, Object> root, String key) {
        Object raw = root.get(key);
        if (raw == null) {
            return List.of();
        }
        if (!(raw instanceof List)) {
            throw new IllegalArgumentException(key + " 必须是列表");
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object element : (List<Object>) raw) {
            if (!(element instanceof Map)) {
                throw new IllegalArgumentException(key + " 列表元素必须是对象");
            }
            out.add((Map<String, Object>) element);
        }
        return out;
    }

    private static String str(Map<String, Object> item, String key) {
        return StringUtil.toString(item.get(key));
    }

    private static int intOf(Map<String, Object> item, String key, int fallback) {
        Object v = item.get(key);
        if (v == null) {
            return fallback;
        }
        if (v instanceof Number n) {
            return n.intValue();
        }
        return Integer.parseInt(String.valueOf(v).trim());
    }

    private static boolean bool(Map<String, Object> item, String key) {
        Object v = item.get(key);
        if (v == null) {
            return false;
        }
        if (v instanceof Boolean b) {
            return b;
        }
        return Boolean.parseBoolean(String.valueOf(v).trim());
    }

}
