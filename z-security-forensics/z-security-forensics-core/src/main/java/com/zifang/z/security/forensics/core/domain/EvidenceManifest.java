package com.zifang.z.security.forensics.core.domain;

import java.time.Instant;
import java.util.List;

/**
 * 取证清单 —— 一次取证的目录与摘要。
 *
 * @param caseId     案件号
 * @param deviceId   设备 id
 * @param createdAt  生成时间
 * @param evidences  证据列表
 */
public record EvidenceManifest(
        String caseId,
        String deviceId,
        Instant createdAt,
        List<Evidence> evidences) {

    public EvidenceManifest {
        evidences = evidences == null ? List.of() : List.copyOf(evidences);
    }

    /** 证据条数。 */
    public int size() {
        return evidences.size();
    }
}
