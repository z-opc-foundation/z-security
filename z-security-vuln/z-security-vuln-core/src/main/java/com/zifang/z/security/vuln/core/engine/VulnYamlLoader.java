package com.zifang.z.security.vuln.core.engine;

import com.zifang.z.security.vuln.core.domain.Asset;
import com.zifang.z.security.vuln.core.domain.AssetCriticality;
import com.zifang.z.security.vuln.core.domain.Finding;
import com.zifang.z.security.vuln.core.domain.RemediationStatus;
import com.zifang.z.security.vuln.core.domain.Vulnerability;
import com.zifang.z.security.vuln.core.domain.VulnCatalog;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import com.zifang.util.core.lang.StringUtil;

/**
 * YAML 装载器 —— 漏洞目录 / 资产目录 / 样例 findings（snakeyaml）。
 *
 * <p>⚠️ 漏洞目录<b>不写「级别」字段</b>：只写 CVSS 分数（可空），级别一律由
 * {@code Severity.fromNullable} 派生，避免两处真源对不上。
 *
 * <p>⚠️ 内置目录与样例是<b>样例</b>不是全集：真实数据由宿主注入。
 */
public final class VulnYamlLoader {

    /** 内置漏洞目录。 */
    public static final String BUILTIN_VULN_CATALOG = "vuln/catalog/vulnerability-catalog.yaml";
    /** 内置资产目录。 */
    public static final String BUILTIN_ASSET_CATALOG = "vuln/catalog/asset-catalog.yaml";
    /** 内置样例 findings。 */
    public static final String BUILTIN_FINDINGS = "vuln/samples/findings.yaml";

    /** 内置样例 findings 的登记参照时刻：样例快照锚定在这一刻（注册校验用；F-004 的例外在此刻尚未到期，之后才到期）。 */
    public static final Instant BUILTIN_SNAPSHOT_AT = Instant.parse("2026-11-01T00:00:00Z");

    private VulnYamlLoader() {
    }

    /**
     * 载入内置目录（漏洞目录 + 资产目录）。
     *
     * @return 目录
     */
    public static VulnCatalog builtinCatalog() {
        return new VulnCatalog(
                vulnerabilitiesFromResource(BUILTIN_VULN_CATALOG),
                assetsFromResource(BUILTIN_ASSET_CATALOG));
    }

    /**
     * 载入内置样例 findings。
     *
     * @return findings
     */
    public static List<Finding> builtinFindings() {
        try (InputStream in = open(BUILTIN_FINDINGS)) {
            return findingsFromYaml(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取内置样例 findings 失败", e);
        }
    }

    /**
     * 从资源读漏洞列表。
     *
     * @param resource 类路径资源
     * @return 漏洞列表
     */
    public static List<Vulnerability> vulnerabilitiesFromResource(String resource) {
        try (InputStream in = open(resource)) {
            return vulnerabilitiesFromYaml(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取漏洞目录失败: " + resource, e);
        }
    }

    /**
     * 从资源读资产列表。
     *
     * @param resource 类路径资源
     * @return 资产列表
     */
    public static List<Asset> assetsFromResource(String resource) {
        try (InputStream in = open(resource)) {
            return assetsFromYaml(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取资产目录失败: " + resource, e);
        }
    }

    /**
     * 解析漏洞目录 YAML。
     *
     * @param in YAML 输入流
     * @return 漏洞列表
     */
    @SuppressWarnings("unchecked")
    public static List<Vulnerability> vulnerabilitiesFromYaml(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        Object raw = root == null ? null : root.get("vulnerabilities");
        if (raw == null) {
            return List.of();
        }
        if (!(raw instanceof List<?> rows)) {
            throw new IllegalArgumentException("vulnerabilities 必须是列表");
        }
        List<Vulnerability> out = new ArrayList<>();
        for (Object element : rows) {
            if (!(element instanceof Map<?, ?> row)) {
                throw new IllegalArgumentException("vulnerabilities 列表元素必须是对象");
            }
            Map<String, Object> item = (Map<String, Object>) row;
            Double cvss = nullableNumber(item.get("cvss"));
            out.add(new Vulnerability(
                    str(item, "vulnId"),
                    str(item, "cwe"),
                    str(item, "title"),
                    cvss,
                    bool(item.get("kev")),
                    bool(item.get("exploitAvailable")),
                    str(item, "publishedAt")));
        }
        return out;
    }

    /**
     * 解析资产目录 YAML。
     *
     * @param in YAML 输入流
     * @return 资产列表
     */
    @SuppressWarnings("unchecked")
    public static List<Asset> assetsFromYaml(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        Object raw = root == null ? null : root.get("assets");
        if (raw == null) {
            return List.of();
        }
        if (!(raw instanceof List<?> rows)) {
            throw new IllegalArgumentException("assets 必须是列表");
        }
        List<Asset> out = new ArrayList<>();
        for (Object element : rows) {
            if (!(element instanceof Map<?, ?> row)) {
                throw new IllegalArgumentException("assets 列表元素必须是对象");
            }
            Map<String, Object> item = (Map<String, Object>) row;
            String criticality = str(item, "criticality");
            out.add(new Asset(
                    str(item, "assetId"),
                    str(item, "name"),
                    str(item, "owner"),
                    parseCriticality(criticality),
                    bool(item.get("internetExposed")),
                    str(item, "zone")));
        }
        return out;
    }

    /**
     * 解析 findings YAML。
     *
     * @param in YAML 输入流
     * @return findings
     */
    @SuppressWarnings("unchecked")
    public static List<Finding> findingsFromYaml(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        Object raw = root == null ? null : root.get("findings");
        if (raw == null) {
            return List.of();
        }
        if (!(raw instanceof List<?> rows)) {
            throw new IllegalArgumentException("findings 必须是列表");
        }
        List<Finding> out = new ArrayList<>();
        for (Object element : rows) {
            if (!(element instanceof Map<?, ?> row)) {
                throw new IllegalArgumentException("findings 列表元素必须是对象");
            }
            Map<String, Object> item = (Map<String, Object>) row;
            RemediationStatus status;
            try {
                status = RemediationStatus.valueOf(String.valueOf(item.get("status")).trim());
            } catch (RuntimeException e) {
                throw new IllegalArgumentException("非法处置状态: " + item.get("status") + "（finding " + item.get("findingId") + "）");
            }
            out.add(new Finding(
                    str(item, "findingId"),
                    str(item, "vulnId"),
                    str(item, "assetId"),
                    status,
                    instant(item, "detectedAt", true),
                    instant(item, "dueAt", false),
                    instant(item, "remediatedAt", false),
                    instant(item, "verifiedAt", false),
                    instant(item, "acceptedUntil", false),
                    str(item, "acceptedReason"),
                    str(item, "falsePositiveReason"),
                    str(item, "note")));
        }
        return out;
    }

    private static InputStream open(String resource) {
        InputStream in = VulnYamlLoader.class.getClassLoader().getResourceAsStream(resource);
        if (in == null) {
            throw new IllegalStateException("内置资源缺失: " + resource);
        }
        return in;
    }

    private static AssetCriticality parseCriticality(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("资产关键度 criticality 不能为空");
        }
        try {
            return AssetCriticality.valueOf(value.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("非法资产关键度: " + value);
        }
    }

    private static String str(Map<String, Object> item, String key) {
        return StringUtil.toString(item.get(key));
    }

    private static boolean bool(Object v) {
        if (v == null) {
            return false;
        }
        if (v instanceof Boolean b) {
            return b;
        }
        return Boolean.parseBoolean(String.valueOf(v).trim());
    }

    private static Double nullableNumber(Object v) {
        if (v == null) {
            return null;
        }
        String s = String.valueOf(v).trim();
        if (s.isEmpty() || "null".equalsIgnoreCase(s)) {
            return null;
        }
        if (v instanceof Number n) {
            return n.doubleValue();
        }
        return Double.parseDouble(s);
    }

    private static Instant instant(Map<String, Object> item, String key, boolean required) {
        String raw = str(item, key);
        if (raw == null || raw.isBlank()) {
            if (required) {
                throw new IllegalArgumentException(key + " 不能为空（finding " + item.get("findingId") + "）");
            }
            return null;
        }
        String s = raw.trim();
        if (s.length() == 10) {
            // 纯日期（如 2026-11-01）⇒ 按 UTC 当日 00:00:00 解释
            return LocalDate.parse(s).atStartOfDay().toInstant(ZoneOffset.UTC);
        }
        return Instant.parse(s);
    }
}
