package com.zifang.z.security.supplychain.core.domain;

import java.util.List;

/**
 * 供应链评估报告 —— 一个制品的完整放行判断。
 *
 * @param artifact         被评估的制品
 * @param verification     制品核验结果
 * @param vulnerabilities  漏洞发现
 * @param licenseFindings  许可证判定
 * @param decision         准入结论
 * @param reasons          全部理由
 * @param blockingReasons  阻断理由
 * @param reviewReasons    待复核理由
 */
public record SupplyChainReport(
        Artifact artifact,
        ArtifactVerification verification,
        List<VulnerabilityFinding> vulnerabilities,
        List<LicenseFinding> licenseFindings,
        AdmissionDecision decision,
        List<String> reasons,
        List<String> blockingReasons,
        List<String> reviewReasons) {

    public SupplyChainReport {
        if (artifact == null) {
            throw new IllegalArgumentException("制品不能为空");
        }
        if (decision == null) {
            throw new IllegalArgumentException("准入结论不能为空");
        }
        if (vulnerabilities == null) {
            vulnerabilities = List.of();
        }
        if (licenseFindings == null) {
            licenseFindings = List.of();
        }
        if (reasons == null) {
            reasons = List.of();
        }
        if (blockingReasons == null) {
            blockingReasons = List.of();
        }
        if (reviewReasons == null) {
            reviewReasons = List.of();
        }
        vulnerabilities = List.copyOf(vulnerabilities);
        licenseFindings = List.copyOf(licenseFindings);
        reasons = List.copyOf(reasons);
        blockingReasons = List.copyOf(blockingReasons);
        reviewReasons = List.copyOf(reviewReasons);
    }

    /** 待处置的漏洞（不含「不受影响」）。 */
    public List<VulnerabilityFinding> actionableVulnerabilities() {
        return vulnerabilities.stream().filter(VulnerabilityFinding::actionable).toList();
    }
}
