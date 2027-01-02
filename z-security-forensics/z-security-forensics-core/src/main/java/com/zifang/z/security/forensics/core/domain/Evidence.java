package com.zifang.z.security.forensics.core.domain;

import java.time.Instant;
import java.util.Map;

/**
 * 一份证据 —— 取证的基本单元。
 *
 * @param evidenceId   证据号
 * @param type         证据类型
 * @param name         证据名称（路径 / 进程 / 端口集）
 * @param sha256       内容摘要（目录与快照是清单摘要）
 * @param sizeBytes    字节数（快照为 0）
 * @param collectedAt  采集时间
 * @param deviceId     设备 id
 * @param attributes   附加属性（权限位、mtime、pid …）
 */
public record Evidence(
        String evidenceId,
        EvidenceType type,
        String name,
        String sha256,
        long sizeBytes,
        Instant collectedAt,
        String deviceId,
        Map<String, String> attributes) {

    public Evidence {
        if (evidenceId == null || evidenceId.isBlank()) {
            throw new IllegalArgumentException("证据号不能为空");
        }
        if (type == null || name == null || name.isBlank()) {
            throw new IllegalArgumentException("证据字段缺失: " + evidenceId);
        }
        attributes = attributes == null ? Map.of() : Map.copyOf(attributes);
    }

    /** 是否带内容摘要（可用于自校验）。 */
    public boolean verifiable() {
        return sha256 != null && !sha256.isBlank();
    }
}
