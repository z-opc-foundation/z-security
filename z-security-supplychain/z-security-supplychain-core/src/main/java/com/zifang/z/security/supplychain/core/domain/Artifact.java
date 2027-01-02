package com.zifang.z.security.supplychain.core.domain;

import java.util.List;

/**
 * 制品 —— 要放行（或不放行）的那一个构建产物。
 *
 * @param name          制品名
 * @param version       版本
 * @param digestAlgorithm 摘要算法（sha256）
 * @param digest        摘要值（十六进制）
 * @param signature     签名（Base64），可空 = 未签名
 * @param signatureAlgorithm 签名算法（SHA256withRSA 等），可空
 * @param keyId         签名密钥标识
 * @param signedAt      签名时间
 * @param provenance    构建来源信息（如流水线地址）
 */
public record Artifact(
        String name,
        String version,
        String digestAlgorithm,
        String digest,
        String signature,
        String signatureAlgorithm,
        String keyId,
        String signedAt,
        String provenance) {

    public Artifact {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("制品名不能为空");
        }
        if (digestAlgorithm == null || digestAlgorithm.isBlank()) {
            throw new IllegalArgumentException("摘要算法不能为空: " + name);
        }
    }

    /** 制品坐标。 */
    public String coordinate() {
        return name + ":" + version;
    }

    /** 是否带签名。 */
    public boolean signed() {
        return signature != null && !signature.isBlank();
    }
}
