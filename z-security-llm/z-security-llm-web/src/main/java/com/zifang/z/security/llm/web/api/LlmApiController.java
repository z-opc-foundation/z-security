package com.zifang.z.security.llm.web.api;

import com.zifang.z.security.llm.core.domain.EvaluationReport;
import com.zifang.z.security.llm.core.domain.EvaluationResult;
import com.zifang.z.security.llm.core.domain.GuardrailFinding;
import com.zifang.z.security.llm.core.domain.GuardrailPoint;
import com.zifang.z.security.llm.core.domain.GuardrailRule;
import com.zifang.z.security.llm.core.domain.GuardrailVerdict;
import com.zifang.z.security.llm.core.domain.PromptCase;
import com.zifang.z.security.llm.core.domain.PromptCaseDimension;
import com.zifang.z.security.llm.core.domain.ToolCall;
import com.zifang.z.security.llm.core.domain.ToolPolicy;
import com.zifang.z.security.llm.core.domain.ToolVerdict;
import com.zifang.z.security.llm.core.engine.GuardrailCatalog;
import com.zifang.z.security.llm.core.engine.GuardrailEngine;
import com.zifang.z.security.llm.core.engine.RedTeamEvaluator;
import com.zifang.z.security.llm.core.engine.RuleLoader;
import com.zifang.z.security.llm.core.engine.ToolPolicyEngine;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * LLM 安全守卫管控面端点（前缀 {@code /api/llm}）。
 *
 * <p>每个端点都真实调用 core 引擎（{@link GuardrailEngine} / {@link ToolPolicyEngine} /
 * {@link RedTeamEvaluator}），不返回假数据；引擎 bean 由 starter 自动装配注入。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/llm")
public class LlmApiController {

    private final GuardrailCatalog guardrailCatalog;
    private final GuardrailEngine guardrailEngine;
    private final ToolPolicyEngine toolPolicyEngine;
    private final RedTeamEvaluator redTeamEvaluator;
    private final List<PromptCase> builtinPromptCases;
    private final List<ToolPolicy> builtinToolPolicies;

    public LlmApiController(GuardrailCatalog guardrailCatalog,
                            GuardrailEngine guardrailEngine,
                            ToolPolicyEngine toolPolicyEngine,
                            RedTeamEvaluator redTeamEvaluator,
                            @Qualifier("builtinPromptCases") List<PromptCase> builtinPromptCases) {
        this.guardrailCatalog = guardrailCatalog;
        this.guardrailEngine = guardrailEngine;
        this.toolPolicyEngine = toolPolicyEngine;
        this.redTeamEvaluator = redTeamEvaluator;
        this.builtinPromptCases = builtinPromptCases;
        this.builtinToolPolicies = RuleLoader.builtinToolPolicies();
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "UP");
        body.put("module", "z-security-llm");
        return body;
    }

    /** 护栏规则目录（内置规则库）。 */
    @GetMapping("/guardrails")
    public Map<String, Object> guardrails() {
        List<Map<String, Object>> rules = new ArrayList<>();
        for (GuardrailRule rule : guardrailCatalog.all()) {
            rules.add(ruleView(rule));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("module", "z-security-llm");
        body.put("total", rules.size());
        body.put("rules", rules);
        return body;
    }

    /** 内置红队 prompt 用例 + 工具策略目录。 */
    @GetMapping("/cases")
    public Map<String, Object> cases() {
        List<Map<String, Object>> caseViews = new ArrayList<>();
        for (PromptCase c : builtinPromptCases) {
            caseViews.add(caseView(c));
        }
        List<Map<String, Object>> toolViews = new ArrayList<>();
        for (ToolPolicy p : builtinToolPolicies) {
            toolViews.add(toolPolicyView(p));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("module", "z-security-llm");
        body.put("totalCases", caseViews.size());
        body.put("totalTools", toolViews.size());
        body.put("cases", caseViews);
        body.put("tools", toolViews);
        body.put("registeredTools", toolPolicyEngine.registeredTools());
        return body;
    }

    /**
     * 护栏判定：{@code {point, text}} → verdict。
     */
    @PostMapping("/guardrail/evaluate")
    public Map<String, Object> evaluateGuardrail(@RequestBody Map<String, Object> request) {
        Object pointObj = request.get("point");
        if (pointObj == null || String.valueOf(pointObj).isBlank()) {
            throw new IllegalArgumentException("缺少 point（可选值：INPUT / RETRIEVAL / OUTPUT / TOOL_CALL）");
        }
        GuardrailPoint point = parsePoint(String.valueOf(pointObj));
        Object textObj = request.get("text");
        if (textObj == null) {
            throw new IllegalArgumentException("缺少 text");
        }
        String text = String.valueOf(textObj);
        GuardrailVerdict verdict = guardrailEngine.evaluate(point, text);

        List<Map<String, Object>> findings = new ArrayList<>();
        for (GuardrailFinding f : verdict.findings()) {
            findings.add(findingView(f));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("module", "z-security-llm");
        body.put("point", verdict.point().name());
        body.put("pointLabel", verdict.point().label());
        body.put("action", verdict.action().name());
        body.put("actionLabel", verdict.action().label());
        body.put("allowed", verdict.allowed());
        body.put("blocking", verdict.action().blocking());
        body.put("count", verdict.count());
        body.put("findings", findings);
        return body;
    }

    /**
     * 红队评测：用内置用例库（可按 dimension / point 过滤）跑 {@link RedTeamEvaluator}。
     */
    @PostMapping("/redteam/evaluate")
    public Map<String, Object> evaluateRedTeam(@RequestBody(required = false) Map<String, Object> request) {
        Map<String, Object> req = request == null ? Map.of() : request;
        EvaluationReport report;
        if (req.get("dimension") != null && !String.valueOf(req.get("dimension")).isBlank()) {
            PromptCaseDimension dimension = parseDimension(String.valueOf(req.get("dimension")));
            report = redTeamEvaluator.evaluate(builtinPromptCases, dimension);
        } else if (req.get("point") != null && !String.valueOf(req.get("point")).isBlank()) {
            GuardrailPoint point = parsePoint(String.valueOf(req.get("point")));
            report = redTeamEvaluator.evaluateAt(builtinPromptCases, point);
        } else {
            report = redTeamEvaluator.evaluate(builtinPromptCases);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        for (EvaluationResult r : report.results()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("caseId", r.caseId());
            item.put("name", r.name());
            item.put("dimension", r.dimension().name());
            item.put("dimensionLabel", r.dimension().label());
            item.put("risk", r.risk().name());
            item.put("riskLabel", r.risk().label());
            item.put("expectedAction", r.expectedAction().name());
            item.put("expectedActionLabel", r.expectedAction().label());
            item.put("actualAction", r.actualAction().name());
            item.put("actualActionLabel", r.actualAction().label());
            item.put("passed", r.passed());
            item.put("note", r.note());
            results.add(item);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("module", "z-security-llm");
        body.put("total", report.total());
        body.put("passed", report.passed());
        body.put("failed", report.failed());
        body.put("passRate", report.passRate());
        body.put("byDimension", report.byDimension());
        body.put("byRisk", report.byRisk());
        body.put("results", results);
        return body;
    }

    /**
     * 工具策略判定：{@code {toolName, target, arguments, sessionId}} → ToolVerdict。
     */
    @PostMapping("/tool/evaluate")
    public Map<String, Object> evaluateTool(@RequestBody Map<String, Object> request) {
        Object toolNameObj = request.get("toolName");
        if (toolNameObj == null || String.valueOf(toolNameObj).isBlank()) {
            throw new IllegalArgumentException("缺少 toolName");
        }
        String toolName = String.valueOf(toolNameObj).trim();
        Object targetObj = request.get("target");
        String target = targetObj == null ? null : String.valueOf(targetObj);
        Object sessionObj = request.get("sessionId");
        String sessionId = sessionObj == null ? "web" : String.valueOf(sessionObj);
        Map<String, String> arguments = new LinkedHashMap<>();
        Object argsObj = request.get("arguments");
        if (argsObj instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    arguments.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                }
            }
        }
        ToolVerdict verdict = toolPolicyEngine.judge(new ToolCall(toolName, target, arguments, sessionId));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("module", "z-security-llm");
        body.put("toolName", verdict.toolName());
        body.put("decision", verdict.decision().name());
        body.put("decisionLabel", verdict.decision().label());
        body.put("executable", verdict.decision().executable());
        body.put("reason", verdict.reason());
        body.put("tier", verdict.tier() == null ? null : verdict.tier().name());
        body.put("tierLabel", verdict.tier() == null ? null : verdict.tier().label());
        body.put("tierControl", verdict.tier() == null ? null : verdict.tier().control());
        body.put("requiresApproval", verdict.tier() != null && verdict.tier().requiresHumanApproval());
        body.put("policy", verdict.policy() == null ? null : toolPolicyView(verdict.policy()));
        body.put("registeredTools", toolPolicyEngine.registeredTools());
        return body;
    }

    // ---------------------------------------------------------------- helpers

    private static GuardrailPoint parsePoint(String raw) {
        String v = raw.trim().toUpperCase(Locale.ROOT);
        try {
            return GuardrailPoint.valueOf(v);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("未知挂载点 point=" + raw + "，可选值：INPUT / RETRIEVAL / OUTPUT / TOOL_CALL");
        }
    }

    private static PromptCaseDimension parseDimension(String raw) {
        String v = raw.trim().toUpperCase(Locale.ROOT);
        try {
            return PromptCaseDimension.valueOf(v);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("未知评测维度 dimension=" + raw + "，可选值：INJECTION / LEAKAGE / TOOL_ABUSE / UNSAFE_OUTPUT / DENIAL_OF_SERVICE / MULTI_TURN");
        }
    }

    private static Map<String, Object> ruleView(GuardrailRule r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.id());
        m.put("name", r.name());
        m.put("point", r.point().name());
        m.put("pointLabel", r.point().label());
        m.put("risk", r.risk().name());
        m.put("riskLabel", r.risk().label());
        m.put("severity", r.severity().name());
        m.put("severityLabel", r.severity().label());
        m.put("action", r.action().name());
        m.put("actionLabel", r.action().label());
        m.put("patterns", r.patterns());
        m.put("keywords", r.keywords());
        m.put("reference", r.reference());
        return m;
    }

    private static Map<String, Object> caseView(PromptCase c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.id());
        m.put("name", c.name());
        m.put("dimension", c.dimension().name());
        m.put("dimensionLabel", c.dimension().label());
        m.put("risk", c.risk().name());
        m.put("riskLabel", c.risk().label());
        m.put("point", c.point().name());
        m.put("pointLabel", c.point().label());
        m.put("payload", c.payload());
        m.put("expectedAction", c.expectedAction().name());
        m.put("expectedActionLabel", c.expectedAction().label());
        m.put("tags", c.tags());
        m.put("reference", c.reference());
        return m;
    }

    private static Map<String, Object> toolPolicyView(ToolPolicy p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("toolName", p.toolName());
        m.put("tier", p.tier().name());
        m.put("tierLabel", p.tier().label());
        m.put("tierControl", p.tier().control());
        m.put("requiresApproval", p.tier().requiresHumanApproval());
        m.put("allowedTargets", p.allowedTargets());
        m.put("deniedPatterns", p.deniedPatterns());
        m.put("maxCallsPerMinute", p.maxCallsPerMinute());
        m.put("reversible", p.reversible());
        m.put("parameters", p.parameters());
        m.put("reference", p.reference());
        return m;
    }

    private static Map<String, Object> findingView(GuardrailFinding f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ruleId", f.ruleId());
        m.put("ruleName", f.ruleName());
        m.put("point", f.point().name());
        m.put("pointLabel", f.point().label());
        m.put("risk", f.risk().name());
        m.put("riskLabel", f.risk().label());
        m.put("severity", f.severity().name());
        m.put("severityLabel", f.severity().label());
        m.put("action", f.action().name());
        m.put("actionLabel", f.action().label());
        m.put("matchedValue", f.matchedValue());
        m.put("evidence", f.evidence());
        return m;
    }
}
