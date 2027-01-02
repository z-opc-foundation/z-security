package com.zifang.z.security.redteam.core.report;

import com.zifang.z.security.redteam.core.domain.DetectionBacklog;
import com.zifang.z.security.redteam.core.domain.DetectionBacklogItem;
import com.zifang.util.core.lang.StringUtil;

/**
 * 检测工程待办 CSV —— 一行一条待办，可直接贴进排期表。
 *
 * <p>这是紫队最该被消费的产物：不是「我们覆盖了 57%」，而是「这三条要做」。
 */
public final class BacklogCsvWriter {

    /**
     * 渲染待办 CSV。
     *
     * @param backlog 待办清单
     * @return CSV 文本
     */
    public String write(DetectionBacklog backlog) {
        StringBuilder out = new StringBuilder();
        out.append("待办号,技术,战术,当前状态,优先级,建议取数来源,建议规则,理由\n");
        for (DetectionBacklogItem item : backlog.items()) {
            out.append(String.join(",",
                    csv(item.id()),
                    csv(item.technique()),
                    csv(item.tactic()),
                    csv(item.coverage().label()),
                    String.valueOf(item.priority()),
                    csv(String.join("/", item.suggestedDataSource())),
                    csv(item.suggestedRule()),
                    csv(item.rationale()))).append('\n');
        }
        return out.toString();
    }

    /** CSV 字段转义（含逗号/引号/换行时加引号）。 */
    static String csv(String value) {
        return StringUtil.csvEscape(value);
    }
}
