package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.Artifact;
import com.zifang.z.security.supplychain.core.domain.ArtifactVerification;
import com.zifang.z.security.supplychain.core.domain.DigestStatus;
import com.zifang.z.security.supplychain.core.domain.SignatureStatus;

import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * 制品核验 —— 摘要核对 + 签名验签。
 *
 * <p>两个结论**分开报**：
 * <ul>
 *   <li>摘要核对：把制品**实际内容**重新算一遍摘要，跟期望值（以及制品自己声明的摘要）比。
 *       两者任一对不上就是 {@link DigestStatus#MISMATCH}——制品被换过或构建过程不可信。</li>
 *   <li>签名验签：用公钥对**实际内容算出的摘要**验签。</li>
 * </ul>
 *
 * <p>⚠️ **验不出来 ≠ 没签**：缺公钥、算法不认识、签名编码坏了，
 * 一律判 {@link SignatureStatus#UNVERIFIABLE}，不判「未签名」，
 * 更不判「通过」。假装验过是这套工具最要命的错。
 */
public final class ArtifactVerifier {

    /**
     * 核验制品。
     *
     * @param artifact       制品
     * @param content        制品**实际内容**字节（可空 = 只能验签不能核摘要）
     * @param expectedDigest 期望摘要（十六进制），可空
     * @param publicKey      验签公钥（X.509 DER 的 Base64），可空
     * @return 核验结果
     */
    public ArtifactVerification verify(Artifact artifact, byte[] content, String expectedDigest, String publicKey) {
        if (artifact == null) {
            throw new IllegalArgumentException("制品不能为空");
        }
        List<String> notes = new ArrayList<>();

        DigestStatus digestStatus = verifyDigest(artifact, content, expectedDigest, notes);
        SignatureStatus signatureStatus = verifySignature(artifact, content, publicKey, notes);

        return new ArtifactVerification(artifact, digestStatus, signatureStatus,
                expectedDigest, artifact.keyId(), notes);
    }

    private DigestStatus verifyDigest(Artifact artifact, byte[] content, String expectedDigest, List<String> notes) {
        if (content == null) {
            notes.add("未提供制品实际内容，无法核对摘要");
            return DigestStatus.NOT_PROVIDED;
        }
        String actual;
        try {
            MessageDigest md = MessageDigest.getInstance(artifact.digestAlgorithm());
            actual = hex(md.digest(content));
        } catch (java.security.NoSuchAlgorithmException e) {
            notes.add("不认识摘要算法 " + artifact.digestAlgorithm());
            return DigestStatus.UNVERIFIABLE;
        }
        if (expectedDigest != null && !expectedDigest.isBlank()
                && !actual.equalsIgnoreCase(expectedDigest.trim())) {
            notes.add("摘要不一致：实际 " + actual + "，期望 " + expectedDigest.trim());
            return DigestStatus.MISMATCH;
        }
        if (artifact.digest() != null && !artifact.digest().isBlank()
                && !actual.equalsIgnoreCase(artifact.digest().trim())) {
            notes.add("摘要不一致：实际 " + actual + "，制品声明 " + artifact.digest().trim());
            return DigestStatus.MISMATCH;
        }
        if ((expectedDigest == null || expectedDigest.isBlank())
                && (artifact.digest() == null || artifact.digest().isBlank())) {
            notes.add("既没有期望摘要也没有制品声明摘要，无从核对");
            return DigestStatus.NOT_PROVIDED;
        }
        return DigestStatus.VERIFIED;
    }

    private SignatureStatus verifySignature(Artifact artifact, byte[] content, String publicKey, List<String> notes) {
        if (!artifact.signed()) {
            notes.add("制品未签名");
            return SignatureStatus.UNSIGNED;
        }
        if (publicKey == null || publicKey.isBlank()) {
            notes.add("未提供验签公钥，签名无法验证（不等于没签）");
            return SignatureStatus.UNVERIFIABLE;
        }
        if (artifact.signatureAlgorithm() == null || artifact.signatureAlgorithm().isBlank()) {
            notes.add("制品未声明签名算法");
            return SignatureStatus.UNVERIFIABLE;
        }
        if (content == null) {
            notes.add("未提供制品实际内容，无法取摘要验签");
            return SignatureStatus.UNVERIFIABLE;
        }
        try {
            byte[] keyBytes = Base64.getDecoder().decode(publicKey.trim());
            PublicKey key = KeyFactory.getInstance(keyAlgorithm(artifact.signatureAlgorithm()))
                    .generatePublic(new X509EncodedKeySpec(keyBytes));
            Signature verifier = Signature.getInstance(artifact.signatureAlgorithm());
            verifier.initVerify(key);
            MessageDigest md = MessageDigest.getInstance(artifact.digestAlgorithm());
            verifier.update(md.digest(content));
            if (verifier.verify(Base64.getDecoder().decode(artifact.signature().trim()))) {
                return SignatureStatus.VERIFIED;
            }
            notes.add("验签失败：签名与制品实际内容对不上");
            return SignatureStatus.INVALID;
        } catch (java.security.NoSuchAlgorithmException e) {
            notes.add("不支持的签名算法 " + artifact.signatureAlgorithm());
            return SignatureStatus.UNVERIFIABLE;
        } catch (java.security.GeneralSecurityException | IllegalArgumentException e) {
            notes.add("验签无法完成：" + e.getClass().getSimpleName());
            return SignatureStatus.UNVERIFIABLE;
        }
    }

    /** 由签名算法推出密钥算法（RSA / EC）。 */
    private static String keyAlgorithm(String signatureAlgorithm) {
        String upper = signatureAlgorithm.toUpperCase(Locale.ROOT);
        return upper.contains("ECDSA") ? "EC" : "RSA";
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
