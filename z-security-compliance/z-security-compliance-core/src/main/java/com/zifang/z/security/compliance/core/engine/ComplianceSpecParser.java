package com.zifang.z.security.compliance.core.engine;

import com.zifang.util.core.lang.MapUtil;
import com.zifang.z.security.compliance.core.domain.ComplianceFramework;
import com.zifang.z.security.compliance.core.domain.ControlItem;
import com.zifang.z.security.compliance.core.domain.EvidenceSeverity;
import com.zifang.z.security.compliance.core.domain.FindingEvidence;
import org.yaml.snakeyaml.Yaml;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 合规规格解析器 —— 控制项库（YAML / Map）与 finding 证据（YAML / Map 列表）解析。
 *
 * <p>合法输入校验（全部抛 {@link IllegalArgumentException}，不静默跳过）：
 * <ul>
 *   <li>非法 YAML / JSON 文本或顶层结构不对；</li>
 *   <li>控制项：缺必填字段（controlId / framework / title / requirement / category / severity / mapsTo）、
 *       未知框架、非法严重度、非法 minLevel、controlId 重复；</li>
 *   <li>证据：缺必填字段（evidenceId / sourceRepo / kind / severity / passed）、非法严重度、evidenceId 重复。</li>
 * </ul>
 */
public final class ComplianceSpecParser {

    private ComplianceSpecParser() {
    }

    // ------------------------------------------------------------------ YAML 入口

    /**
     * 解析控制项库 YAML（根对象形如 {@code controls: [...]}）。
     *
     * @param in YAML 输入流
     * @return 控制项列表
     */
    public static List<ControlItem> controlsFromYaml(InputStream in) {
        Object root = loadYaml(in, "控制项库");
        return controlsFromRoot(root);
    }

    /**
     * 解析控制项库 YAML 字符串。
     *
     * @param yaml YAML 文本
     * @return 控制项列表
     */
    public static List<ControlItem> controlsFromYamlString(String yaml) {
        if (yaml == null) {
            throw new IllegalArgumentException("控制项库 YAML 不能为空");
        }
        return controlsFromYaml(new ByteArrayInputStream(yaml.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * 解析证据 YAML（根对象形如 {@code findings: [...]}）。
     *
     * @param in YAML 输入流
     * @return 证据列表
     */
    public static List<FindingEvidence> findingsFromYaml(InputStream in) {
        Object root = loadYaml(in, "证据");
        return findingsFromRoot(root);
    }

    /**
     * 解析证据 YAML 字符串。
     *
     * @param yaml YAML 文本
     * @return 证据列表
     */
    public static List<FindingEvidence> findingsFromYamlString(String yaml) {
        if (yaml == null) {
            throw new IllegalArgumentException("证据 YAML 不能为空");
        }
        return findingsFromYaml(new ByteArrayInputStream(yaml.getBytes(StandardCharsets.UTF_8)));
    }

    // ------------------------------------------------------------------ 结构化入口

    /**
     * 从解析后的根对象（{@code Map} 含 {@code controls}）提取控制项。
     *
     * @param root YAML / JSON 解析后的根对象
     * @return 控制项列表
     */
    public static List<ControlItem> controlsFromRoot(Object root) {
        if (!(root instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("控制项库顶层必须是对象（形如 controls: [...]）");
        }
        Object raw = map.get("controls");
        if (raw == null) {
            throw new IllegalArgumentException("控制项库缺少 controls 列表");
        }
        return controlsFromList(raw);
    }

    /**
     * 从列表（每个元素是 Map）解析控制项。
     *
     * @param rows 控制项列表
     * @return 控制项列表
     */
    public static List<ControlItem> controlsFromList(Object rows) {
        if (!(rows instanceof List<?> list)) {
            throw new IllegalArgumentException("controls 必须是列表");
        }
        List<ControlItem> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        int index = 0;
        for (Object element : list) {
            index++;
            if (!(element instanceof Map<?, ?> row)) {
                throw new IllegalArgumentException("controls 第 " + index + " 个元素必须是对象");
            }
            ControlItem item = controlFromMap(castMap(row), index);
            if (!seen.add(item.controlId())) {
                throw new IllegalArgumentException("控制项编号重复: " + item.controlId());
            }
            out.add(item);
        }
        return out;
    }

    /**
     * 从解析后的根对象（{@code Map} 含 {@code findings}）提取证据。
     *
     * @param root YAML / JSON 解析后的根对象
     * @return 证据列表
     */
    public static List<FindingEvidence> findingsFromRoot(Object root) {
        if (!(root instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("证据顶层必须是对象（形如 findings: [...]）");
        }
        Object raw = map.get("findings");
        if (raw == null) {
            throw new IllegalArgumentException("证据缺少 findings 列表");
        }
        return findingsFromList(raw);
    }

    /**
     * 从列表（每个元素是 Map）解析证据。
     *
     * @param rows 证据列表
     * @return 证据列表
     */
    public static List<FindingEvidence> findingsFromList(Object rows) {
        if (!(rows instanceof List<?> list)) {
            throw new IllegalArgumentException("findings 必须是列表");
        }
        List<FindingEvidence> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        int index = 0;
        for (Object element : list) {
            index++;
            if (!(element instanceof Map<?, ?> row)) {
                throw new IllegalArgumentException("findings 第 " + index + " 个元素必须是对象");
            }
            FindingEvidence ev = evidenceFromMap(castMap(row), index);
            if (!seen.add(ev.evidenceId())) {
                throw new IllegalArgumentException("证据编号重复: " + ev.evidenceId());
            }
            out.add(ev);
        }
        return out;
    }

    // ------------------------------------------------------------------ 字段解析

    private static ControlItem controlFromMap(Map<String, Object> item, int index) {
        String controlId = requiredStr(item, "controlId", "controls 第 " + index + " 项");
        String frameworkRaw = requiredStr(item, "framework", "控制项 " + controlId);
        ComplianceFramework framework;
        try {
            framework = ComplianceFramework.parse(frameworkRaw);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("控制项 " + controlId + "：" + e.getMessage());
        }
        String title = requiredStr(item, "title", "控制项 " + controlId);
        String requirement = requiredStr(item, "requirement", "控制项 " + controlId);
        String category = requiredStr(item, "category", "控制项 " + controlId);
        EvidenceSeverity severity;
        try {
            severity = EvidenceSeverity.parse(requiredStr(item, "severity", "控制项 " + controlId));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("控制项 " + controlId + "：" + e.getMessage());
        }
        int minLevel = intValue(item.get("minLevel"), 0, "控制项 " + controlId + " 的 minLevel");
        Object mapsRaw = item.get("mapsTo");
        if (mapsRaw == null) {
            throw new IllegalArgumentException("控制项 " + controlId + " 缺少必填字段 mapsTo");
        }
        if (!(mapsRaw instanceof List<?> kinds)) {
            throw new IllegalArgumentException("控制项 " + controlId + " 的 mapsTo 必须是列表");
        }
        List<String> mapsTo = new ArrayList<>();
        for (Object k : kinds) {
            if (k == null || String.valueOf(k).isBlank()) {
                throw new IllegalArgumentException("控制项 " + controlId + " 的 mapsTo 里不能有空项");
            }
            mapsTo.add(String.valueOf(k).trim());
        }
        return new ControlItem(
                controlId, framework, title, requirement, category, minLevel, severity, mapsTo,
                MapUtil.parseStringValue(item, "guidance"));
    }

    private static FindingEvidence evidenceFromMap(Map<String, Object> item, int index) {
        String evidenceId = requiredStr(item, "evidenceId", "findings 第 " + index + " 项");
        String sourceRepo = requiredStr(item, "sourceRepo", "证据 " + evidenceId);
        String kind = requiredStr(item, "kind", "证据 " + evidenceId);
        EvidenceSeverity severity;
        try {
            severity = EvidenceSeverity.parse(requiredStr(item, "severity", "证据 " + evidenceId));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("证据 " + evidenceId + "：" + e.getMessage());
        }
        if (!item.containsKey("passed") || item.get("passed") == null) {
            throw new IllegalArgumentException("证据 " + evidenceId + " 缺少必填字段 passed（true/false，必须显式给出）");
        }
        boolean passed = boolValue(item.get("passed"), "证据 " + evidenceId + " 的 passed");
        return new FindingEvidence(
                evidenceId,
                sourceRepo,
                kind,
                severity,
                passed,
                MapUtil.parseStringValue(item, "observedValue"),
                MapUtil.parseStringValue(item, "resourceId"),
                MapUtil.parseStringValue(item, "note"));
    }

    // ------------------------------------------------------------------ helpers

    private static Object loadYaml(InputStream in, String what) {
        if (in == null) {
            throw new IllegalArgumentException(what + " 输入流不能为空");
        }
        try {
            return new Yaml().load(in);
        } catch (RuntimeException e) {
            String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            int nl = msg.indexOf('\n');
            throw new IllegalArgumentException("非法 YAML（" + what + "）: " + (nl > 0 ? msg.substring(0, nl) : msg));
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Map<?, ?> row) {
        return (Map<String, Object>) row;
    }

    private static String requiredStr(Map<String, Object> item, String key, String where) {
        Object v = item.get(key);
        if (v == null || String.valueOf(v).isBlank()) {
            throw new IllegalArgumentException(where + " 缺少必填字段 " + key);
        }
        return String.valueOf(v).trim();
    }

    private static int intValue(Object v, int defaultValue, String where) {
        if (v == null) {
            return defaultValue;
        }
        if (v instanceof Number n) {
            if (n.doubleValue() != Math.rint(n.doubleValue())) {
                throw new IllegalArgumentException(where + " 必须是整数: " + v);
            }
            return n.intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(v).trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(where + " 必须是整数: " + v);
        }
    }

    private static boolean boolValue(Object v, String where) {
        if (v instanceof Boolean b) {
            return b;
        }
        String s = String.valueOf(v).trim().toLowerCase();
        if ("true".equals(s)) {
            return true;
        }
        if ("false".equals(s)) {
            return false;
        }
        throw new IllegalArgumentException(where + " 必须是 true/false: " + v);
    }
}
