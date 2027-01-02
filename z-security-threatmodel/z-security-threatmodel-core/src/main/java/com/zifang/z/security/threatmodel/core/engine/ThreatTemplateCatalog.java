package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.DfdElementKind;
import com.zifang.util.core.lang.StringUtil;
import com.zifang.z.security.threatmodel.core.domain.StrideCategory;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 威胁模板库 —— YAML 装载 + 装载期校验。
 *
 * <p>模板是知识资产：改模板不改代码。装载期把「五维初值越界」「类别不认识」
 * 这类问题卡掉——模板写错了，推导出一堆错的候选威胁，比没有模板更坏。
 */
public final class ThreatTemplateCatalog {

    /** 内置模板库资源路径。 */
    public static final String BUILTIN_RESOURCE = "threatmodel/templates/threat-templates.yaml";

    private final List<ThreatTemplate> templates;

    private ThreatTemplateCatalog(List<ThreatTemplate> templates) {
        this.templates = Collections.unmodifiableList(templates);
    }

    /** 用给定模板建库。 */
    public static ThreatTemplateCatalog of(List<ThreatTemplate> templates) {
        validate(templates);
        return new ThreatTemplateCatalog(new ArrayList<>(templates));
    }

    /**
     * 载入内置模板库。
     *
     * @return 内置模板库
     */
    public static ThreatTemplateCatalog builtin() {
        try (InputStream in = ThreatTemplateCatalog.class.getClassLoader().getResourceAsStream(BUILTIN_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("内置威胁模板库缺失：" + BUILTIN_RESOURCE);
            }
            return fromYaml(in);
        } catch (IOException e) {
            throw new IllegalStateException("读取内置威胁模板库失败", e);
        }
    }

    /**
     * 从 YAML 载入模板库。
     *
     * @param in YAML 输入流
     * @return 模板库
     */
    @SuppressWarnings("unchecked")
    public static ThreatTemplateCatalog fromYaml(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        if (root == null) {
            throw new IllegalArgumentException("威胁模板库为空");
        }
        Object listObj = root.get("templates");
        if (!(listObj instanceof List)) {
            throw new IllegalArgumentException("威胁模板库缺少 templates 列表");
        }
        List<ThreatTemplate> templates = new ArrayList<>();
        for (Map<String, Object> item : (List<Map<String, Object>>) listObj) {
            Map<String, Object> scores = (Map<String, Object>) item.get("scores");
            if (scores == null) {
                throw new IllegalArgumentException("威胁模板缺少 scores");
            }
            templates.add(new ThreatTemplate(
                    StrideCategory.valueOf(str(item, "category").toUpperCase(Locale.ROOT)),
                    optStr(item, "fromKind"),
                    optStr(item, "toKind"),
                    bool(item, "requireBoundaryCrossing"),
                    bool(item, "requireUnencrypted"),
                    str(item, "attackVector"),
                    optStr(item, "description"),
                    new int[]{
                            intOf(scores, "damage"),
                            intOf(scores, "reproducibility"),
                            intOf(scores, "exploitability"),
                            intOf(scores, "affectedUsers"),
                            intOf(scores, "discoverability")},
                    item.containsKey("confidence") ? intOf(item, "confidence") : 50));
        }
        return of(templates);
    }

    /** 装载期校验。 */
    static void validate(List<ThreatTemplate> templates) {
        for (ThreatTemplate t : templates) {
            // 五维初值越界会在构造 DreadScore 时抛，这里先挡一道，给出更准的提示
            try {
                t.score(new com.zifang.z.security.threatmodel.core.domain.DfdFlow(
                        "F0", "a", "b", "d", "p", false, false), null, null);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("威胁模板初值非法（" + t.category() + "）：" + e.getMessage());
            }
        }
    }

    /**
     * 找适用于「这条流 + 这一类 STRIDE」的模板。
     *
     * @param flow     数据流
     * @param from     源元素（可空）
     * @param to       目标元素（可空）
     * @param category 威胁类别
     * @return 模板（无匹配返回空）
     */
    public ThreatTemplate find(com.zifang.z.security.threatmodel.core.domain.DfdFlow flow,
                                com.zifang.z.security.threatmodel.core.domain.DfdElement from,
                                com.zifang.z.security.threatmodel.core.domain.DfdElement to,
                                StrideCategory category) {
        for (ThreatTemplate t : templates) {
            if (t.category() == category && t.matches(flow, from, to)) {
                return t;
            }
        }
        return null;
    }

    /** 全部模板。 */
    public List<ThreatTemplate> all() {
        return templates;
    }

    /** 模板条数。 */
    public int size() {
        return templates.size();
    }

    private static String str(Map<String, Object> map, String key) {
        Object v = map.get(key);
        if (v == null || String.valueOf(v).isBlank()) {
            throw new IllegalArgumentException("威胁模板缺少字段 " + key);
        }
        return String.valueOf(v).trim();
    }

    private static String optStr(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return StringUtil.trim(StringUtil.toString(v));
    }

    private static boolean bool(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v != null && Boolean.parseBoolean(String.valueOf(v));
    }

    private static int intOf(Map<String, Object> map, String key) {
        Object v = map.get(key);
        if (v == null) {
            throw new IllegalArgumentException("缺少字段 " + key);
        }
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("字段 " + key + " 不是整数: " + v);
        }
    }

    /** 元素类型枚举（供模板 YAML 与代码对齐）。 */
    public static String kindNames() {
        StringBuilder sb = new StringBuilder();
        for (DfdElementKind kind : DfdElementKind.values()) {
            if (sb.length() > 0) {
                sb.append("/");
            }
            sb.append(kind.name().toLowerCase(Locale.ROOT));
        }
        return sb.toString();
    }
}
