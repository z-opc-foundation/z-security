package com.zifang.z.security.cloud.core.domain;

import java.util.List;
import java.util.Map;

/**
 * 内置样例：一次审计的输入（资源快照 + 可选的调用记录）。
 *
 * @param snapshot        快照（含 usage）
 * @param rawSnapshotMap  原始快照 Map（/sample 直接回显）
 * @param rawUsageMap     原始调用记录 Map（/sample 直接回显；可空）
 * @param resourceCount   快照中的资源数
 * @param usagePrincipals 调用记录覆盖的 principal 数（无记录为 0）
 * @param usageActions    调用记录中的动作总数
 */
public record CloudSample(
        CloudSnapshot snapshot,
        Map<String, Object> rawSnapshotMap,
        Map<String, Object> rawUsageMap,
        int resourceCount,
        int usagePrincipals,
        int usageActions) {

    public CloudSample {
        rawSnapshotMap = rawSnapshotMap == null ? Map.of() : rawSnapshotMap;
        rawUsageMap = rawUsageMap == null ? Map.of() : rawUsageMap;
    }

    /** 资源列表。 */
    public List<CloudResource> resources() {
        return snapshot.resources();
    }
}
