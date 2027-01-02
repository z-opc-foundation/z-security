package com.zifang.z.security.supplychain.core.domain;

/**
 * 准入策略 —— 什么条件下放行。
 *
 * <p>每条规则都是一个**独立**的闸，不是一个总分：
 * 「有严重漏洞就拒」和「没签名就拒」不能互相抵消——
 * 一个安全的制品配一个不签名的构建，仍然是不该放行的。
 *
 * @param maxBlockingCvss     阻断阈值：该级别及以上的**精确命中**漏洞 ⇒ 拒绝
 * @param rejectOnDeniedLicense 命中禁用许可证 ⇒ 拒绝
 * @param rejectOnUnknownLicense 许可证认不出 ⇒ 拒绝（否则默认放行，等于没这条规则）
 * @param requireSignature    要求签名验签通过（否则拒绝）
 * @param requireCompleteSbom 要求 SBOM 完整性为「完整」（否则拒绝）
 * @param rejectOnUndeterminedMatch 存在「不确定」的版本匹配 ⇒ 拒绝（否则待复核）
 */
public record AdmissionPolicy(
        double maxBlockingCvss,
        boolean rejectOnDeniedLicense,
        boolean rejectOnUnknownLicense,
        boolean requireSignature,
        boolean requireCompleteSbom,
        boolean rejectOnUndeterminedMatch) {

    public AdmissionPolicy {
        if (maxBlockingCvss < 0 || maxBlockingCvss > 10) {
            throw new IllegalArgumentException("CVSS 阈值必须在 0-10: " + maxBlockingCvss);
        }
    }

    /** 宽松策略：只阻断严重漏洞与禁用许可证，其余待复核。 */
    public static AdmissionPolicy permissive() {
        return new AdmissionPolicy(9.0, true, false, false, false, false);
    }

    /** 严格策略：签名 + 完整清单 + 高危漏洞都阻断。 */
    public static AdmissionPolicy strict() {
        return new AdmissionPolicy(7.0, true, true, true, true, true);
    }
}
