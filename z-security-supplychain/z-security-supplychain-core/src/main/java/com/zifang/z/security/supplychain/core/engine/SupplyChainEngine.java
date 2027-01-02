package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.AdmissionDecision;
import com.zifang.z.security.supplychain.core.domain.AdmissionPolicy;
import com.zifang.z.security.supplychain.core.domain.Artifact;
import com.zifang.z.security.supplychain.core.domain.ArtifactVerification;
import com.zifang.z.security.supplychain.core.domain.DigestStatus;
import com.zifang.z.security.supplychain.core.domain.LicenseFinding;
import com.zifang.z.security.supplychain.core.domain.LicensePolicy;
import com.zifang.z.security.supplychain.core.domain.LicenseVerdict;
import com.zifang.z.security.supplychain.core.domain.MatchConfidence;
import com.zifang.z.security.supplychain.core.domain.Sbom;
import com.zifang.z.security.supplychain.core.domain.SbomCompleteness;
import com.zifang.z.security.supplychain.core.domain.SignatureStatus;
import com.zifang.z.security.supplychain.core.domain.SupplyChainReport;
import com.zifang.z.security.supplychain.core.domain.Vulnerability;
import com.zifang.z.security.supplychain.core.domain.VulnerabilityFinding;

import java.util.ArrayList;
import java.util.List;

/**
 * 供应链编排器 —— 「这个制品能不能放行」。
 *
 * <p>准入闸的口径：**每条规则都是一个独立闸，不是一个总分**。
 * 有严重漏洞和没签名不能互相抵消——安全的制品配上不签名的构建，仍然不放行。
 *
 * <p>结论三档：
 * <ul>
 *   <li>{@link AdmissionDecision#REJECT} —— 命中任一阻断条件；</li>
 *   <li>{@link AdmissionDecision#NEEDS_REVIEW} —— 没阻断但有不确定项，需人拍板；</li>
 *   <li>{@link AdmissionDecision#ALLOW} —— 没阻断也没不确定项。</li>
 * </ul>
 */
public final class SupplyChainEngine {

    private final VulnerabilityDb vulnerabilityDb;
    private final LicensePolicy licensePolicy;
    private final AdmissionPolicy admissionPolicy;
    private final VulnerabilityMatcher matcher = new VulnerabilityMatcher();
    private final LicenseClassifier licenseClassifier = new LicenseClassifier();
    private final ArtifactVerifier artifactVerifier = new ArtifactVerifier();

    /**
     * 用内置漏洞库 + 内置许可证策略 + 严格准入策略建编排器。
     *
     * @return 编排器
     */
    public static SupplyChainEngine builtin() {
        return new SupplyChainEngine(VulnerabilityDb.builtin(), LicensePolicyLoader.builtin(),
                AdmissionPolicy.strict());
    }

    /**
     * 建编排器。
     *
     * @param vulnerabilityDb 漏洞库
     * @param licensePolicy   许可证策略
     * @param admissionPolicy 准入策略
     */
    public SupplyChainEngine(VulnerabilityDb vulnerabilityDb, LicensePolicy licensePolicy,
                             AdmissionPolicy admissionPolicy) {
        if (vulnerabilityDb == null || licensePolicy == null || admissionPolicy == null) {
            throw new IllegalArgumentException("漏洞库 / 许可证策略 / 准入策略都不能为空");
        }
        this.vulnerabilityDb = vulnerabilityDb;
        this.licensePolicy = licensePolicy;
        this.admissionPolicy = admissionPolicy;
    }

    /**
     * 评估一个制品。
     *
     * @param artifact       制品
     * @param content        制品实际内容（可空 = 只能验签不能核摘要）
     * @param sbom           物料清单
     * @param expectedDigest 期望摘要（可空）
     * @param publicKey      验签公钥（BASE64 X.509，可空）
     * @return 供应链评估报告
     */
    public SupplyChainReport evaluate(Artifact artifact, byte[] content, Sbom sbom,
                                      String expectedDigest, String publicKey) {
        if (artifact == null) {
            throw new IllegalArgumentException("制品不能为空");
        }
        if (sbom == null) {
            throw new IllegalArgumentException("物料清单不能为空");
        }

        ArtifactVerification verification = artifactVerifier.verify(artifact, content, expectedDigest, publicKey);
        List<VulnerabilityFinding> findings = matcher.match(sbom, vulnerabilityDb.list());
        List<LicenseFinding> licenses = licenseClassifier.classify(sbom, licensePolicy);

        List<String> blocking = new ArrayList<>();
        List<String> review = new ArrayList<>();

        collectVulnerabilityReasons(findings, blocking, review);
        collectLicenseReasons(licenses, blocking, review);
        collectVerificationReasons(verification, blocking, review);
        collectCompletenessReasons(sbom, blocking, review);

        AdmissionDecision decision;
        if (!blocking.isEmpty()) {
            decision = AdmissionDecision.REJECT;
        } else if (!review.isEmpty()) {
            decision = AdmissionDecision.NEEDS_REVIEW;
        } else {
            decision = AdmissionDecision.ALLOW;
        }

        List<String> reasons = new ArrayList<>();
        reasons.addAll(blocking);
        reasons.addAll(review);
        return new SupplyChainReport(artifact, verification, findings, licenses,
                decision, reasons, blocking, review);
    }

    private void collectVulnerabilityReasons(List<VulnerabilityFinding> findings,
                                             List<String> blocking, List<String> review) {
        for (VulnerabilityFinding f : findings) {
            if (f.confidence() == MatchConfidence.NOT_AFFECTED) {
                continue;
            }
            if (f.confidence() == MatchConfidence.UNDETERMINED) {
                String text = f.vulnerabilityId() + "（" + f.component() + "）：版本区间判不出来，需人工确认";
                if (admissionPolicy.rejectOnUndeterminedMatch()) {
                    blocking.add(text);
                } else {
                    review.add(text);
                }
                continue;
            }
            if (f.cvssScore() >= admissionPolicy.maxBlockingCvss()) {
                blocking.add(f.vulnerabilityId() + "（" + f.component() + "）CVSS " + f.cvssScore()
                        + " ≥ 阻断阈值 " + admissionPolicy.maxBlockingCvss());
            }
        }
    }

    private void collectLicenseReasons(List<LicenseFinding> licenses,
                                       List<String> blocking, List<String> review) {
        for (LicenseFinding f : licenses) {
            if (f.verdict() == LicenseVerdict.DENIED) {
                if (admissionPolicy.rejectOnDeniedLicense()) {
                    blocking.add("许可证禁止 " + f.component() + "：" + f.reason());
                }
            } else if (f.verdict() == LicenseVerdict.REVIEW_REQUIRED) {
                if (admissionPolicy.rejectOnUnknownLicense()) {
                    blocking.add("许可证待复核 " + f.component() + "：" + f.reason());
                } else {
                    review.add("许可证待复核 " + f.component() + "：" + f.reason());
                }
            } else if (f.verdict() == LicenseVerdict.UNKNOWN) {
                String text = "许可证未知 " + f.component() + "：" + f.reason();
                if (admissionPolicy.rejectOnUnknownLicense()) {
                    blocking.add(text);
                } else {
                    review.add(text);
                }
            }
        }
    }

    private void collectVerificationReasons(ArtifactVerification v,
                                            List<String> blocking, List<String> review) {
        if (v.digestStatus() == DigestStatus.MISMATCH) {
            blocking.add("摘要不一致：" + String.join("；", v.notes()));
        } else if (v.digestStatus() == DigestStatus.UNVERIFIABLE) {
            review.add("摘要无法核对：" + String.join("；", v.notes()));
        }
        switch (v.signatureStatus()) {
            case INVALID -> blocking.add("验签失败：签名与制品内容对不上");
            case UNSIGNED -> {
                if (admissionPolicy.requireSignature()) {
                    blocking.add("制品未签名（策略要求签名）");
                }
            }
            case UNVERIFIABLE -> review.add("签名无法验证（不等于没签）：" + String.join("；", v.notes()));
            default -> {
            }
        }
    }

    private void collectCompletenessReasons(Sbom sbom, List<String> blocking, List<String> review) {
        SbomCompleteness completeness = sbom.completeness();
        if (completeness == SbomCompleteness.COMPLETE) {
            return;
        }
        String text = "SBOM 完整性为「" + completeness.label() + "」：未发现漏洞不代表没有漏洞";
        if (admissionPolicy.requireCompleteSbom()) {
            blocking.add(text);
        } else {
            review.add(text);
        }
    }

    /** 漏洞库。 */
    public VulnerabilityDb vulnerabilityDb() {
        return vulnerabilityDb;
    }

    /** 许可证策略。 */
    public LicensePolicy licensePolicy() {
        return licensePolicy;
    }

    /** 准入策略。 */
    public AdmissionPolicy admissionPolicy() {
        return admissionPolicy;
    }
}
