package com.zifang.z.security.cloud.core.domain;

import java.util.Locale;

/** 云资源类型（快照里的统一资源大类）。 */
public enum ResourceType {
    COMPUTE,
    STORAGE,
    DATABASE,
    NETWORK,
    IAM,
    CLUSTER,
    POD;

    /**
     * 解析资源类型：空白/不认识 ⇒ {@link IllegalArgumentException}（缺资源类型是非法输入）。
     *
     * @param raw 原始文本
     * @return 类型
     */
    public static ResourceType parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("资源缺少 type（必填：COMPUTE/STORAGE/DATABASE/NETWORK/IAM/CLUSTER/POD）");
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        for (ResourceType t : values()) {
            if (t.name().equals(normalized)) {
                return t;
            }
        }
        throw new IllegalArgumentException("非法资源 type: " + raw + "（可选 COMPUTE/STORAGE/DATABASE/NETWORK/IAM/CLUSTER/POD）");
    }
}
