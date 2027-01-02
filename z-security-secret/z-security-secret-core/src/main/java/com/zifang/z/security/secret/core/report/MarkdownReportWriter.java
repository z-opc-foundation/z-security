package com.zifang.z.security.secret.core.report;

import com.zifang.z.security.secret.core.domain.Certainty;
import com.zifang.z.security.secret.core.domain.ScanReport;
import com.zifang.z.security.secret.core.domain.SecretFinding;
import com.zifang.z.security.secret.core.domain.Severity;

import java.util.List;
import com.zifang.util.core.lang.StringUtil;

/**
 * 凭据泄露 Markdown 报告 —— **阻断项优先**，全程只出现掩码与指纹。
 *
 * <ul>
 *   <li>§一 阻断项（masked）—— 未忽略的 CONFIRMED_PATTERN && CRITICAL/HIGH；</li>
 *   <li>§二 待人工复核（熵可疑）—— 未忽略的非阻断项（熵可疑与 MEDIUM 以下）；</li>
 *   <li>§三 已忽略清单与原因 —— 路径白名单 / 值占位符 / 指纹白名单，不静默丢；</li>
 *   <li>§四 规则与口径 —— 掩码 / 指纹 / 不混报 / 不联网验证。</li>
 * </ul>
 */
public final class MarkdownReportWriter {

    /**
     * 渲染报告。
     *
     * @param report 扫描报告
     * @return Markdown 文本
     */
    public String write(ScanReport report) {
        StringBuilder out = new StringBuilder();
        out.append("# 凭据泄露检测报告\n\n");
        out.append("**准入结论**：").append(report.gateVerdict().name())
                .append("（").append(report.gateVerdict().label()).append("）\n\n");
        out.append("> 所有命中均为**结构命中，未联网验证有效性**；证据只给掩码值、掩码上下文与指纹，不含凭据原文。\n\n");

        out.append("## 一、阻断项（masked）\n\n");
        appendFindingsTable(out, report.blockingFindings(), "无阻断项。\n\n");

        out.append("## 二、待人工复核（熵可疑）\n\n");
        List<SecretFinding> review = report.reviewFindings();
        if (review.isEmpty()) {
            out.append("无待人工复核项。\n\n");
        } else {
            out.append("> 熵可疑只说明「看起来像随机串」，**不能单独判阻断**；请人工确认是否真实凭据。\n\n");
            appendFindingsTable(out, review, "");
        }

        out.append("## 三、已忽略清单与原因\n\n");
        List<SecretFinding> ignored = report.ignoredFindings();
        if (ignored.isEmpty()) {
            out.append("无已忽略项。\n\n");
        } else {
            out.append("| 路径 | 行 | 规则 | 级别 | 掩码值 | 指纹 | 忽略原因 |\n");
            out.append("|---|---|---|---|---|---|---|\n");
            for (SecretFinding f : ignored) {
                out.append("| ").append(cell(f.path()))
                        .append(" | ").append(f.line())
                        .append(" | ").append(cell(f.ruleId()))
                        .append(" | ").append(f.severity().name())
                        .append(" | `").append(cell(f.maskedValue())).append("`")
                        .append(" | `").append(cell(f.fingerprint())).append("`")
                        .append(" | ").append(cell(f.ignoreReason())).append(" |\n");
            }
            out.append("\n");
        }

        out.append("## 四、规则与口径\n\n");
        out.append("- 统计：文件 ").append(report.summary().files())
                .append(" · 命中 ").append(report.summary().findings())
                .append(" · 未忽略 ").append(report.summary().activeFindings())
                .append(" · 已忽略 ").append(report.summary().ignored())
                .append(" · 重复合并 ").append(report.summary().duplicates()).append("\n");
        out.append("- 掩码：保留前 4 与后 4，中间用 `*`（至少 4 个）；长度不足 8 全 `*`；报告内永不出现凭据原文。\n");
        out.append("- 指纹：SHA-256 前 12 位 hex，仅用于同值判重与白名单比对；同文件同指纹只报一条（重复次数记入 duplicates）。\n");
        out.append("- 确定性：`CONFIRMED_PATTERN`（规则结构命中）与 `SUSPECTED_ENTROPY`（仅靠熵判可疑）分开报，**两者不混报**。\n");
        out.append("- 熵只到 MEDIUM：熵可疑 severity 最高 MEDIUM，不冒充 HIGH/CRITICAL，**不能单独判 FAIL**。\n");
        out.append("- 白名单命中仍列出：路径白名单 > 值占位符/规则 allowlistPatterns > fingerprint 白名单，命中即 `ignored=true` 并给出原因。\n");
        out.append("- 未联网验证 ≠ 无效：所有 finding `verified=false`，文案固定「结构命中，未联网验证有效性」；不询问 provider，不把凭据发出去。\n");
        return out.toString();
    }

    private void appendFindingsTable(StringBuilder out, List<SecretFinding> findings, String emptyText) {
        if (findings.isEmpty()) {
            out.append(emptyText);
            return;
        }
        out.append("| 路径 | 行:列 | 规则 | 类别 | 级别 | 确定性 | 掩码值 | 指纹 | 重复 |\n");
        out.append("|---|---|---|---|---|---|---|---|---|\n");
        for (SecretFinding f : findings) {
            out.append("| ").append(cell(f.path()))
                    .append(" | ").append(f.line()).append(':').append(f.column())
                    .append(" | ").append(cell(f.ruleId()))
                    .append(" | ").append(f.kind().name())
                    .append(" | ").append(f.severity().name())
                    .append(" | ").append(f.certainty().name())
                    .append(" | `").append(cell(f.maskedValue())).append("`")
                    .append(" | `").append(cell(f.fingerprint())).append("`")
                    .append(" | ").append(f.duplicates())
                    .append(" |\n");
        }
        out.append("\n");
    }

    private static String cell(String raw) {
        return StringUtil.markdownCell(raw);
    }

    /** 供外部判断级别是否阻断档（与引擎口径一致）。 */
    public static boolean blockingSeverity(Severity severity) {
        return severity != null && severity.blockingLevel();
    }

    /** 供外部判断确定性标签（与引擎口径一致）。 */
    public static String certaintyLabel(Certainty certainty) {
        return certainty == null ? "" : certainty.label();
    }
}
