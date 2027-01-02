package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.Artifact;
import com.zifang.z.security.supplychain.core.domain.ArtifactVerification;
import com.zifang.z.security.supplychain.core.domain.DigestStatus;
import com.zifang.z.security.supplychain.core.domain.SignatureStatus;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ArtifactVerifierTest {

    private static KeyPair keyPair;
    private static String publicKeyBase64;

    private final ArtifactVerifier verifier = new ArtifactVerifier();

    private static final byte[] CONTENT = "order-service-1.4.0.jar".getBytes(StandardCharsets.UTF_8);

    @BeforeAll
    static void generateKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keyPair = generator.generateKeyPair();
        publicKeyBase64 = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
    }

    private static String sha256Hex(byte[] content) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(content);
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static String sign(byte[] content) throws Exception {
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(MessageDigest.getInstance("SHA-256").digest(content));
        return Base64.getEncoder().encodeToString(signer.sign());
    }

    private static Artifact signedArtifact(byte[] content) throws Exception {
        return new Artifact("order-service", "1.4.0", "SHA-256", sha256Hex(content),
                sign(content), "SHA256withRSA", "key-1", "2026-12-15T10:00:00Z", "ci://build/42");
    }

    @Test
    void validSignatureAndDigestPass() throws Exception {
        ArtifactVerification v = verifier.verify(signedArtifact(CONTENT), CONTENT, sha256Hex(CONTENT), publicKeyBase64);
        assertEquals(DigestStatus.VERIFIED, v.digestStatus());
        assertEquals(SignatureStatus.VERIFIED, v.signatureStatus());
        assertTrue(v.passed());
    }

    @Test
    void tamperedContentBreaksSignature() throws Exception {
        byte[] tampered = "order-service-1.4.0-evil.jar".getBytes(StandardCharsets.UTF_8);
        ArtifactVerification v = verifier.verify(signedArtifact(CONTENT), tampered, sha256Hex(CONTENT), publicKeyBase64);
        assertEquals(DigestStatus.MISMATCH, v.digestStatus());
        assertEquals(SignatureStatus.INVALID, v.signatureStatus());
        assertFalse(v.passed());
    }

    @Test
    void unsignedArtifactIsUnsignedNotVerified() {
        Artifact artifact = new Artifact("order-service", "1.4.0", "SHA-256", null,
                null, null, null, null, null);
        ArtifactVerification v = verifier.verify(artifact, CONTENT, null, publicKeyBase64);
        assertEquals(SignatureStatus.UNSIGNED, v.signatureStatus());
        assertFalse(v.passed());
    }

    @Test
    void missingPublicKeyIsUnverifiableNotUnsigned() throws Exception {
        // 缺公钥 = 验不了，不等于没签 —— 这一档不能混。
        ArtifactVerification v = verifier.verify(signedArtifact(CONTENT), CONTENT, null, null);
        assertEquals(SignatureStatus.UNVERIFIABLE, v.signatureStatus());
        assertTrue(v.notes().stream().anyMatch(n -> n.contains("不等于没签")));
    }

    @Test
    void unknownAlgorithmIsUnverifiable() throws Exception {
        Artifact artifact = new Artifact("a", "1.0", "SHA-256", sha256Hex(CONTENT),
                "AAAA", "NOPE-WITH-NOTHING", "k1", null, null);
        ArtifactVerification v = verifier.verify(artifact, CONTENT, null, publicKeyBase64);
        assertEquals(SignatureStatus.UNVERIFIABLE, v.signatureStatus());
    }

    @Test
    void digestMismatchAgainstExpectedIsReported() throws Exception {
        String wrong = "0".repeat(64);
        ArtifactVerification v = verifier.verify(signedArtifact(CONTENT), CONTENT, wrong, publicKeyBase64);
        assertEquals(DigestStatus.MISMATCH, v.digestStatus());
    }

    @Test
    void missingContentLeavesDigestNotProvided() throws Exception {
        ArtifactVerification v = verifier.verify(signedArtifact(CONTENT), null, sha256Hex(CONTENT), publicKeyBase64);
        assertEquals(DigestStatus.NOT_PROVIDED, v.digestStatus());
        assertEquals(SignatureStatus.UNVERIFIABLE, v.signatureStatus());
    }

    @Test
    void declaredDigestMismatchIsCaught() throws Exception {
        Artifact artifact = new Artifact("a", "1.0", "SHA-256", "0".repeat(64),
                sign(CONTENT), "SHA256withRSA", "k1", null, null);
        ArtifactVerification v = verifier.verify(artifact, CONTENT, null, publicKeyBase64);
        assertEquals(DigestStatus.MISMATCH, v.digestStatus(), "制品自己声明的摘要与实际内容不符也要报");
    }
}
