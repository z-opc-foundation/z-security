package com.zifang.z.security.vuln.core.domain;

import java.util.ArrayList;
import java.util.List;

/**
 * 风险分 —— <b>仅用于排序</b>，不重新派生级别（级别永远只由 CVSS 决定）。
 *
 * <p>分数与因子<b>一起输出</b>：只给一个总分没人知道为什么排在前面。
 *
 * <p>计算因子（可复算）：
 * <ul>
 *   <li>CVSS 基础分（无 CVSS ⇒ 按 0 计，并明示「未定级，级别不猜」）；</li>
 *   <li>CISA KEV 已知在利用：+3.0；</li>
 *   <li>exploitAvailable：+2.0；</li>
 *   <li>资产 internetExposed：+1.5；</li>
 *   <li>资产关键度 HIGH：+1.5 / MEDIUM：+0.75 / LOW：+0.0。</li>
 * </ul>
 *
 * @param score   总分（保留两位小数）
 * @param factors 因子说明（逐项列出，含 +X）
 */
public record RiskScore(double score, List<String> factors) {

    public static final double KEV_BONUS = 3.0;
    public static final double EXPLOIT_BONUS = 2.0;
    public static final double INTERNET_EXPOSED_BONUS = 1.5;

    public RiskScore {
        if (factors == null) {
            factors = List.of();
        }
        factors = List.copyOf(factors);
    }

    /**
     * 计算一条 finding 的风险分（排序用）。
     *
     * @param vuln  漏洞条目
     * @param asset 资产
     * @return 风险分（分数 + 因子）
     */
    public static RiskScore of(Vulnerability vuln, Asset asset) {
        if (vuln == null || asset == null) {
            throw new IllegalArgumentException("漏洞与资产都不能为空");
        }
        List<String> factors = new ArrayList<>();
        double total = 0.0;

        if (vuln.cvss() == null) {
            factors.add("无 CVSS：基础分按 0 计（级别 UNKNOWN，不猜；仅排序，不重派生级别）");
        } else {
            total += vuln.cvss();
            factors.add("CVSS " + trim(vuln.cvss()) + "（+" + trim(vuln.cvss()) + "）");
        }
        if (vuln.kev()) {
            total += KEV_BONUS;
            factors.add("CISA KEV 已知在利用（+" + trim(KEV_BONUS) + "）");
        }
        if (vuln.exploitAvailable()) {
            total += EXPLOIT_BONUS;
            factors.add("已有可用利用 exploitAvailable（+" + trim(EXPLOIT_BONUS) + "）");
        }
        if (asset.internetExposed()) {
            total += INTERNET_EXPOSED_BONUS;
            factors.add("资产互联网暴露 internetExposed（+" + trim(INTERNET_EXPOSED_BONUS) + "）");
        }
        if (asset.criticality().riskBonus() > 0) {
            total += asset.criticality().riskBonus();
            factors.add("资产关键度 " + asset.criticality().name() + "（+" + trim(asset.criticality().riskBonus()) + "）");
        }
        double rounded = Math.round(total * 100.0) / 100.0;
        return new RiskScore(rounded, factors);
    }

    private static String trim(double v) {
        if (v == Math.rint(v)) {
            return String.valueOf((long) v) + ".0";
        }
        return String.valueOf(v);
    }
}
