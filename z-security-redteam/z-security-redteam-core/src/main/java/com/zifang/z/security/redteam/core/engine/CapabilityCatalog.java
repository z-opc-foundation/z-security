package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.DetectionCapability;
import com.zifang.z.security.redteam.core.domain.DetectionMode;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import com.zifang.util.core.lang.StringUtil;
import com.zifang.util.core.lang.MapUtil;

/**
 * 检测能力目录 —— 我方「已经能发现什么」的登记台账。
 *
 * <p>⚠️ **这是登记，不是事实**：目录里写了「有告警能力」，
 * 只代表有人登记过一条规则，不等于这条规则真能在真实数据上命中。
 * 覆盖率因此只能读作「按登记口径的覆盖率」，报告里会写明这一点。
 */
public final class CapabilityCatalog {

    /** 内置资源路径。 */
    public static final String BUILTIN_RESOURCE = "redteam/capabilities/detection-capabilities.yaml";

    private final Map<String, DetectionCapability> capabilities;

    private CapabilityCatalog(Map<String, DetectionCapability> capabilities) {
        this.capabilities = Map.copyOf(capabilities);
    }

    /**
     * 用给定能力建目录。
     *
     * @param capabilities 能力列表
     * @return 能力目录
     */
    public static CapabilityCatalog of(List<DetectionCapability> capabilities) {
        Map<String, DetectionCapability> map = new LinkedHashMap<>();
        for (DetectionCapability c : capabilities == null ? List.<DetectionCapability>of() : capabilities) {
            if (map.put(c.id(), c) != null) {
                throw new IllegalArgumentException("能力号重复: " + c.id());
            }
        }
        return new CapabilityCatalog(map);
    }

    /**
     * 载入内置能力目录。
     *
     * @return 能力目录
     */
    public static CapabilityCatalog builtin() {
        try (InputStream in = CapabilityCatalog.class.getClassLoader().getResourceAsStream(BUILTIN_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("内置检测能力目录缺失: " + BUILTIN_RESOURCE);
            }
            return fromYaml(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取内置检测能力目录失败", e);
        }
    }

    /**
     * 从 YAML 载入能力目录。
     *
     * @param in YAML 输入流
     * @return 能力目录
     */
    @SuppressWarnings("unchecked")
    public static CapabilityCatalog fromYaml(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        if (root == null) {
            return new CapabilityCatalog(Map.of());
        }
        Object raw = root.get("capabilities");
        if (raw == null) {
            return new CapabilityCatalog(Map.of());
        }
        if (!(raw instanceof List)) {
            throw new IllegalArgumentException("capabilities 必须是列表");
        }
        List<DetectionCapability> list = new ArrayList<>();
        for (Object element : (List<Object>) raw) {
            if (!(element instanceof Map)) {
                throw new IllegalArgumentException("capabilities 列表元素必须是对象");
            }
            Map<String, Object> item = (Map<String, Object>) element;
            DetectionMode mode = DetectionMode.valueOf(String.valueOf(item.get("mode")).trim().toUpperCase());
            list.add(new DetectionCapability(
                    str(item, "id"),
                    str(item, "title"),
                    str(item, "technique"),
                    MapUtil.parseStringList(item, "tactics"),
                    mode,
                    str(item, "dataSource"),
                    str(item, "notes")));
        }
        return of(list);
    }

    /** 全部能力。 */
    public List<DetectionCapability> capabilities() {
        return List.copyOf(capabilities.values());
    }

    /** 能力数。 */
    public int size() {
        return capabilities.size();
    }

    private static String str(Map<String, Object> item, String key) {
        return StringUtil.toString(item.get(key));
    }

}
