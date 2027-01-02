package com.zifang.z.security.cloud.core.domain;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 一次快照的全部输入：资源列表 + 调用记录 + 关联元数据。
 *
 * @param provider      默认云厂商（资源未单独声明时继承）
 * @param accountId     默认账号
 * @param capturedAt    快照采集时刻（ISO-8601 文本，可空）
 * @param resources     资源列表
 * @param usage         调用记录（principalId → 实际调用过的 action；可空 ⇒ CIEM 不评估未使用）
 * @param usagePresent  是否提供了调用记录（决定 UNUSED_PERMISSION 是评估还是 unassessable）
 * @param attributes    快照级扩展元数据（如 rootAccount 信息；可空）
 */
public record CloudSnapshot(
        CloudProvider provider,
        String accountId,
        String capturedAt,
        java.util.List<CloudResource> resources,
        Map<String, java.util.List<String>> usage,
        boolean usagePresent,
        Map<String, Object> attributes) {

    public CloudSnapshot {
        provider = provider == null ? CloudProvider.UNKNOWN : provider;
        resources = resources == null ? java.util.List.of() : java.util.List.copyOf(resources);
        usage = usage == null ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(usage));
        attributes = attributes == null ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(attributes));
    }
}
