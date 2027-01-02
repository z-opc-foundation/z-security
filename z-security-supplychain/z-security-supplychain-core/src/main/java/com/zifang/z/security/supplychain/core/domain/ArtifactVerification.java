package com.zifang.z.security.supplychain.core.domain;

import java.util.List;

/**
 * 制品核验结果 —— 摘要与签名各给一个结论。
 *
 * <p>摘要与签名**分开报**：摘要是「这坨字节是不是我以为的那坨」，
 * 签名是「这坨字节是不是签它的人签的」。前者对后者错，一样有问题。
 *
 * @param artifact          制品
 * @param digestStatus      摘要核对结论
 * @param signatureStatus   验签结论
 * @param expectedDigest    期望摘要（可空 = 没给期望值，只能验签不能核摘要）
 * @param signerKeyId       签名密钥标识
 * @param notes             备注
 */
public record ArtifactVerification(
        Artifact artifact,
        DigestStatus digestStatus,
        SignatureStatus signatureStatus,
        String expectedDigest,
        String signerKeyId,
        List<String> notes) {

    public ArtifactVerification {
        if (artifact == null) {
            throw new IllegalArgumentException("制品不能为空");
        }
        if (digestStatus == null || signatureStatus == null) {
            throw new IllegalArgumentException("核对结论不能为空: " + artifact.name());
        }
        if (notes == null) {
            notes = List.of();
        }
        notes = List.copyOf(notes);
    }

    /** 是否整条链路都通过。 */
    public boolean passed() {
        return digestStatus == DigestStatus.VERIFIED
                && signatureStatus == SignatureStatus.VERIFIED;
    }
}
