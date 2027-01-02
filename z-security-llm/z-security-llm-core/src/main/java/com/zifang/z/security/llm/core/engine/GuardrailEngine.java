package com.zifang.z.security.llm.core.engine;

import com.zifang.z.security.llm.core.domain.GuardrailAction;
import com.zifang.z.security.llm.core.domain.GuardrailFinding;
import com.zifang.z.security.llm.core.domain.GuardrailPoint;
import com.zifang.z.security.llm.core.domain.GuardrailRule;
import com.zifang.z.security.llm.core.domain.GuardrailVerdict;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 护栏引擎 —— 在 LLM 应用的各个挂载点上做模式判定。
 *
 * <p>三条口径：
 * <ol>
 *   <li><b>只报事实，不做定性</b>：命中就是命中，没命中就是没命中；「这算不算攻击」交给人。
 *       护栏的价值不在于聪明，在于**可预期**；</li>
 *   <li><b>结论取最严的</b>：多条规则命中时按最严格的处置走，避免「一条放行盖掉一条阻断」；</li>
 *   <li><b>启发式有天花板</b>：模式匹配抓得住明显的注入与泄露，抓不住高级对抗
 *       ——业界共识是提示注入没有完美解，只能纵深防御。本引擎是其中一层，不是全部。</li>
 * </ol>
 */
public final class GuardrailEngine {

    /** 命中片段的最大展示长度（报告里别把整段密钥贴出来）。 */
    private static final int EVIDENCE_LIMIT = 120;

    private final GuardrailCatalog catalog;

    public GuardrailEngine(GuardrailCatalog catalog) {
        this.catalog = catalog;
    }

    /**
     * 判定输入。
     *
     * @param text 用户输入
     * @return 判定结论
     */
    public GuardrailVerdict evaluateInput(String text) {
        return evaluate(GuardrailPoint.INPUT, text);
    }

    /**
     * 判定检索内容（间接注入的主战场）。
     *
     * @param text 检索/文档内容
     * @return 判定结论
     */
    public GuardrailVerdict evaluateRetrieval(String text) {
        return evaluate(GuardrailPoint.RETRIEVAL, text);
    }

    /**
     * 判定模型输出。
     *
     * @param text 模型输出
     * @return 判定结论
     */
    public GuardrailVerdict evaluateOutput(String text) {
        return evaluate(GuardrailPoint.OUTPUT, text);
    }

    /**
     * 判定任意挂载点。
     *
     * @param point 挂载点
     * @param text  待判定文本
     * @return 判定结论
     */
    public GuardrailVerdict evaluate(GuardrailPoint point, String text) {
        List<GuardrailFinding> findings = new ArrayList<>();
        if (text == null || text.isBlank()) {
            return new GuardrailVerdict(point, findings, GuardrailAction.ALLOW);
        }
        String lower = text.toLowerCase(Locale.ROOT);
        for (GuardrailRule rule : catalog.forPoint(point)) {
            String matched = firstMatch(rule, text, lower);
            if (matched != null) {
                findings.add(new GuardrailFinding(
                        rule.id(), rule.name(), rule.point(), rule.risk(), rule.severity(),
                        rule.action(), truncate(matched),
                        "规则 " + rule.id() + "（" + rule.risk().name() + "）命中片段：" + truncate(matched)));
            }
        }
        GuardrailAction action = GuardrailAction.ALLOW;
        for (GuardrailFinding f : findings) {
            action = action.stricter(f.action());
        }
        return new GuardrailVerdict(point, findings, action);
    }

    /** 规则库。 */
    public GuardrailCatalog catalog() {
        return catalog;
    }

    private static String firstMatch(GuardrailRule rule, String text, String lower) {
        for (String p : rule.patterns()) {
            Pattern pattern = Pattern.compile(p, Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
            Matcher m = pattern.matcher(text);
            if (m.find()) {
                return m.group();
            }
        }
        for (String k : rule.keywords()) {
            if (!k.isBlank() && lower.contains(k.toLowerCase(Locale.ROOT))) {
                return k;
            }
        }
        return null;
    }

    private static String truncate(String s) {
        if (s == null) {
            return null;
        }
        return s.length() <= EVIDENCE_LIMIT ? s : s.substring(0, EVIDENCE_LIMIT) + "…";
    }
}
