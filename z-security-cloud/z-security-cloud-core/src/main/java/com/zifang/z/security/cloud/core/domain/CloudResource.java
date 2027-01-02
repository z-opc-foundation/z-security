package com.zifang.z.security.cloud.core.domain;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 云资源（快照里的统一条目）。
 *
 * <p>{@code attributes} 承载与类型相关的原始字段（如 Pod 的 privileged/runAsNonRoot、存储桶的 publicAcl 等），
 * 由引擎按资源 type 读取；<b>缺字段在引擎层体现在 UNKNOWN，而不是默认 false/合规</b>。
 *
 * @param id         资源 id（必填、快照内唯一）
 * @param provider   云厂商
 * @param accountId  账号 id（可空）
 * @param type       资源类型（必填）
 * @param region     区域（可空）
 * @param name       资源名（可空）
 * @param attributes 原始属性（不可变）
 * @param tags       标签（不可变）
 */
public record CloudResource(
        String id,
        CloudProvider provider,
        String accountId,
        ResourceType type,
        String region,
        String name,
        Map<String, Object> attributes,
        Map<String, String> tags) {

    public CloudResource {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("资源 id 不能为空");
        }
        if (type == null) {
            throw new IllegalArgumentException("资源 " + id + " 缺少 type");
        }
        provider = provider == null ? CloudProvider.UNKNOWN : provider;
        attributes = attributes == null ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(attributes));
        tags = tags == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(tags));
    }

    /** 读取原始属性（不存在或 null ⇒ null；调用方据此判 UNKNOWN）。 */
    public Object attr(String key) {
        return attributes.get(key);
    }
}
