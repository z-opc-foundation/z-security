package com.zifang.z.security.supplychain.core.report;

import com.zifang.z.security.supplychain.core.domain.AdmissionDecision;
import com.zifang.z.security.supplychain.core.domain.ArtifactVerification;
import com.zifang.z.security.supplychain.core.domain.LicenseFinding;
import com.zifang.z.security.supplychain.core.domain.MatchConfidence;
import com.zifang.z.security.supplychain.core.domain.SupplyChainReport;
import com.zifang.z.security.supplychain.core.domain.VulnerabilityFinding;

import java.util.List;

/**
 * 供应链 Markdown 报告 —— **阻断项优先**。
 *
 * <p>第一节就是「为什么不放行」。把结论放在表格后面、或者只给一个总分，
 * 等于让读报告的人自己去翻哪条挂了。
 */
public final class MarkdownReportWriter {

    /**
     * 渲染报告。
     *
     * @param report 供应链评估报告
     * @return Markdown 文本
     */
    public String write(SupplyChainReport report) {
        StringBuilder out = new StringBuilder();
        out.append("# 供应链准入报告 · ").append(report.artifact().coordinate()).append("\n\n");
        out.append("**结论**：").append(report.decision().label()).append("\n\n");

        out.append("## 一、为什么不能放行\n\n");
        if (report.blockingReasons().isEmpty()) {
            out.append("无阻断项。\n\n");
        } else {
            for (String reason : report.blockingReasons()) {
                out.append("- ").append(reason).append("\n");
            }
            out.append("\n");
        }

        if (!report.reviewReasons().isEmpty()) {
            out.append("## 二、需要人拍板\n\n");
            for (String reason : report.reviewReasons()) {
                out.append("- ").append(reason).append("\n");
            }
            out.append("\n");
        }

        out.append("## ").append(report.reviewReasons().isEmpty() ? "二" : "三").append("、漏洞清单\n\n");
        List<VulnerabilityFinding> actionable = report.actionableVulnerabilities();
        if (actionable.isEmpty()) {
            out.append("按当前漏洞库未发现待处置漏洞。\n\n");
            out.append("> 注意：这只说明「在已列出的清单里没查到」，")
                    .append("清单不全时这句话不构成「没有漏洞」。\n\n");
        } else {
            out.append("| 漏洞 | 组件 | 级别 | CVSS | 匹配 | 修复版本 | 直接依赖 |\n");
            out.append("|---|---|---|---|---|---|---|\n");
            for (VulnerabilityFinding f : actionable) {
                out.append("| ").append(f.vulnerabilityId())
                        .append(" | ").append(f.component())
                        .append(" | ").append(f.severity().label())
                        .append(" | ").append(f.cvssScore())
                        .append(" | ").append(f.confidence().label())
                        .append(" | ").append(f.fixAvailable() ? f.fixedVersion() : "无")
                        .append(" | ").append(f.directDependency() ? "是" : "否")
                        .append(" |\n");
            }
            out.append("\n");
            long undetermined = actionable.stream()
                    .filter(f -> f.confidence() == MatchConfidence.UNDETERMINED).count();
            if (undetermined > 0) {
                out.append("> 其中 ").append(undetermined).append(" 条是「版本区间判不出来」——")
                        .append("既不能当受影响也不能当不受影响，须人工确认。\n\n");
            }
        }

        out.append("## ").append(report.reviewReasons().isEmpty() ? "三" : "四").append("、许可证判定\n\n");
        if (report.licenseFindings().isEmpty()) {
            out.append("无组件许可证记录。\n\n");
        } else {
            out.append("| 组件 | 许可证 | 结论 | 理由 |\n|---|---|---|---|\n");
            for (LicenseFinding f : report.licenseFindings()) {
                out.append("| ").append(f.component())
                        .append(" | ").append(f.licenses().isEmpty() ? "—" : String.join("、", f.licenses()))
                        .append(" | ").append(f.verdict().label())
                        .append(" | ").append(f.reason())
                        .append(" |\n");
            }
            out.append("\n");
        }

        out.append("## ").append(report.reviewReasons().isEmpty() ? "四" : "五").append("、制品核验\n\n");
        ArtifactVerification v = report.verification();
        out.append("| 项 | 结论 |\n|---|---|\n");
        out.append("| 摘要核对 | ").append(v.digestStatus().label()).append(" |\n");
        out.append("| 签名验签 | ").append(v.signatureStatus().label()).append(" |\n");
        out.append("| 签名密钥 | ").append(v.signerKeyId() == null ? "—" : v.signerKeyId()).append(" |\n\n");
        if (!v.notes().isEmpty()) {
            out.append("备注：\n\n");
            for (String note : v.notes()) {
                out.append("- ").append(note).append("\n");
            }
            out.append("\n");
        }

        out.append("> 本报告是**按当前漏洞库与许可证策略**的判定，库不是全集。\n");
        out.append("> 「未发现漏洞」只对清单里列出的组件成立；清单不完整时不能推出「没有漏洞」。\n");
        return out.toString();
    }
}
