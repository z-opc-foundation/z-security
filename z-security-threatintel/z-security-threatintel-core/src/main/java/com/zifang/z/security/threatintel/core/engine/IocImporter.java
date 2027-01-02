package com.zifang.z.security.threatintel.core.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.threatintel.core.domain.Ioc;
import com.zifang.z.security.threatintel.core.domain.IocType;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * 指标导入 —— JSON 进、指标出，**带校验与拒绝理由**。
 *
 * <p>坏指标不静默丢弃：每条被拒的都会带上原因。情报来源杂、格式脏，
 * 悄悄丢一半比全量导入更危险——你会以为库里没有它。
 */
public final class IocImporter {

    private static final Pattern IPV4 = Pattern.compile("^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
    private static final Pattern DOMAIN = Pattern.compile("^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$", Pattern.CASE_INSENSITIVE);
    private static final Pattern SHA256 = Pattern.compile("^[0-9a-f]{64}$", Pattern.CASE_INSENSITIVE);
    private static final Pattern CVE = Pattern.compile("^CVE-\\d{4}-\\d{4,}$", Pattern.CASE_INSENSITIVE);
    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    private final ObjectMapper mapper = new ObjectMapper();

    /**
     * 导入结果 —— 有效的与被拒的分开报。
     *
     * @param accepted 有效指标
     * @param rejected 被拒条目（原因）
     */
    public record ImportResult(List<Ioc> accepted, List<String> rejected) {
    }

    /**
     * 从 JSON 数组导入。
     *
     * @param in JSON 输入流（形如 {@code [{...}, {...}]}）
     * @return 导入结果
     */
    public ImportResult importJson(InputStream in) {
        List<Ioc> accepted = new ArrayList<>();
        List<String> rejected = new ArrayList<>();
        JsonNode root;
        try {
            root = mapper.readTree(in);
        } catch (IOException e) {
            rejected.add("JSON 解析失败：" + e.getMessage());
            return new ImportResult(accepted, rejected);
        }
        if (root == null || !root.isArray()) {
            rejected.add("指标文件顶层必须是数组");
            return new ImportResult(accepted, rejected);
        }
        int index = 0;
        for (JsonNode node : root) {
            index++;
            try {
                accepted.add(toIoc(node));
            } catch (IllegalArgumentException e) {
                rejected.add("第 " + index + " 条被拒：" + e.getMessage());
            }
        }
        return new ImportResult(accepted, rejected);
    }

    private Ioc toIoc(JsonNode node) {
        String id = text(node, "id");
        String typeText = text(node, "type");
        IocType type;
        try {
            type = IocType.valueOf(typeText.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("未知指标类型 " + typeText);
        }
        String value = text(node, "value");
        validate(type, value);
        int confidence = node.has("confidence") ? node.get("confidence").asInt() : 50;
        Ioc.Severity severity = Ioc.Severity.MEDIUM;
        if (node.has("severity")) {
            try {
                severity = Ioc.Severity.valueOf(node.get("severity").asText().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("未知严重级别 " + node.get("severity").asText());
            }
        }
        return new Ioc(
                id,
                type,
                value,
                severity,
                confidence,
                instant(node, "firstSeen"),
                instant(node, "lastSeen"),
                strings(node, "tags"),
                node.has("source") ? node.get("source").asText() : "unknown",
                strings(node, "references"));
    }

    /** 按类型校验取值格式。 */
    static void validate(IocType type, String value) {
        switch (type) {
            case IP:
                validateIp(value);
                return;
            case DOMAIN:
                if (!DOMAIN.matcher(value).matches()) {
                    throw new IllegalArgumentException("非法域名：" + value);
                }
                return;
            case HASH_SHA256:
                if (!SHA256.matcher(value).matches()) {
                    throw new IllegalArgumentException("非法 SHA-256：" + value);
                }
                return;
            case CVE:
                if (!CVE.matcher(value).matches()) {
                    throw new IllegalArgumentException("非法 CVE 号：" + value);
                }
                return;
            case EMAIL:
                if (!EMAIL.matcher(value).matches()) {
                    throw new IllegalArgumentException("非法邮箱：" + value);
                }
                return;
            case URL:
                if (!value.startsWith("http://") && !value.startsWith("https://")) {
                    throw new IllegalArgumentException("URL 必须以 http(s) 开头：" + value);
                }
                return;
            default:
                throw new IllegalArgumentException("未支持的指标类型：" + type);
        }
    }

    /** IPv4 校验：允许裸地址或 CIDR 段（{@code 203.0.113.0/24}）。 */
    static void validateIp(String value) {
        int slash = value.indexOf('/');
        if (slash < 0) {
            if (!IPV4.matcher(value).matches()) {
                throw new IllegalArgumentException("非法 IPv4：" + value);
            }
            return;
        }
        String address = value.substring(0, slash);
        if (!IPV4.matcher(address).matches()) {
            throw new IllegalArgumentException("非法 IPv4：" + value);
        }
        String prefix = value.substring(slash + 1);
        try {
            int bits = Integer.parseInt(prefix);
            if (bits < 0 || bits > 32) {
                throw new IllegalArgumentException("非法 CIDR 位长：" + value);
            }
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("非法 CIDR 位长：" + value);
        }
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

    private static Instant instant(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || value.asText().isBlank()) {
            return Instant.now();
        }
        try {
            return Instant.parse(value.asText());
        } catch (RuntimeException e) {
            return Instant.now();
        }
    }
}
