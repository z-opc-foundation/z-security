package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.Dfd;
import com.zifang.z.security.threatmodel.core.domain.DfdElement;
import com.zifang.z.security.threatmodel.core.domain.DfdElementKind;
import com.zifang.z.security.threatmodel.core.domain.DfdFlow;
import com.zifang.z.security.threatmodel.core.domain.DreadScore;
import com.zifang.z.security.threatmodel.core.domain.StrideCategory;
import com.zifang.z.security.threatmodel.core.domain.Threat;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * STRIDE 分析器 —— 从 DFD 推导出**候选**威胁。
 *
 * <p>推导口径：
 * <ul>
 *   <li>对每条数据流，按「从什么进来 / 往什么出去 / 跨不跨边界 / 加没加密」逐类推 STRIDE；</li>
 *   <li>跨信任边界且未加密的流 ⇒ 信息泄露与篡改的置信度更高；</li>
 *   <li>输出方是外部实体的流 ⇒ 假冒与抵赖更突出；</li>
 *   <li>落到数据存储的流 ⇒ 篡改与信息泄露更突出。</li>
 * </ul>
 *
 * <p>⚠️ 产出的是**候选**（{@code candidate=true}），不是事实。
 * 置信度是启发式给的初值，**必须有人复核后才算数**——
 * 把「系统性地列了一遍攻击面」说成「找到了 N 个漏洞」是最常见的误用。
 */
public final class StrideAnalyzer {

    private final ThreatTemplateCatalog catalog;

    public StrideAnalyzer(ThreatTemplateCatalog catalog) {
        this.catalog = catalog;
    }

    /**
     * 对一份 DFD 做 STRIDE 推导。
     *
     * @param dfd 数据流图
     * @return 候选威胁列表
     */
    public List<Threat> analyze(Dfd dfd) {
        List<Threat> threats = new ArrayList<>();
        int seq = 0;
        for (DfdFlow flow : dfd.flows()) {
            DfdElement from = dfd.element(flow.from()).orElse(null);
            DfdElement to = dfd.element(flow.to()).orElse(null);
            for (StrideCategory category : StrideCategory.values()) {
                ThreatTemplate template = catalog.find(flow, from, to, category);
                if (template == null) {
                    continue;
                }
                seq++;
                DreadScore score = template.score(flow, from, to);
                threats.add(new Threat(
                        "TH-" + String.format("%03d", seq),
                        category,
                        to != null ? to.id() : flow.to(),
                        flow.id(),
                        template.attackVector(),
                        template.description(flow, from, to),
                        score,
                        template.confidence(flow, from, to),
                        true));
            }
        }
        return threats;
    }

    /** 按类别分组统计。 */
    public static Map<StrideCategory, Integer> countByCategory(List<Threat> threats) {
        Map<StrideCategory, Integer> counter = new LinkedHashMap<>();
        for (Threat t : threats) {
            counter.merge(t.category(), 1, Integer::sum);
        }
        return counter;
    }

    /** 元素类型的中文标签（模板拼描述时用）。 */
    public static String kindLabel(DfdElementKind kind) {
        return kind == null ? "未知" : kind.label();
    }
}
