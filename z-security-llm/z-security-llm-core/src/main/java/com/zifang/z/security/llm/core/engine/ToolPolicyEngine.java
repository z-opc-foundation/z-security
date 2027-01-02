package com.zifang.z.security.llm.core.engine;

import com.zifang.z.security.llm.core.domain.ToolCall;
import com.zifang.z.security.llm.core.domain.ToolDecision;
import com.zifang.z.security.llm.core.domain.ToolPolicy;
import com.zifang.z.security.llm.core.domain.ToolTier;
import com.zifang.z.security.llm.core.domain.ToolVerdict;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 工具策略引擎 —— 判定「这次工具调用能不能自动执行」。
 *
 * <p>判定顺序（先拒后放）：
 * <ol>
 *   <li><b>白名单外</b> ⇒ 拒绝（工具没登记 = 不许调）；</li>
 *   <li><b>参数含禁止模式</b> ⇒ 拒绝（路径穿越 / 内网地址 / 多语句 SQL / 任意命令）；</li>
 *   <li><b>作用对象不在允许范围</b> ⇒ 拒绝；</li>
 *   <li><b>超限速</b> ⇒ 限速（不是拒绝，是排队）；</li>
 *   <li><b>档位要人工确认</b> ⇒ 需审批（不代批）；</li>
 *   <li>否则放行。</li>
 * </ol>
 */
public final class ToolPolicyEngine {

    private final Map<String, ToolPolicy> policies = new LinkedHashMap<>();
    private final Map<String, Integer> callCounters = new LinkedHashMap<>();

    /**
     * 登记策略。
     *
     * @param policy 策略
     */
    public void register(ToolPolicy policy) {
        policies.put(policy.toolName(), policy);
    }

    /** 登记一组策略。 */
    public void registerAll(List<ToolPolicy> list) {
        for (ToolPolicy p : list) {
            register(p);
        }
    }

    /**
     * 判定一次工具调用。
     *
     * @param call 调用请求
     * @return 判定结论
     */
    public ToolVerdict judge(ToolCall call) {
        ToolPolicy policy = policies.get(call.toolName());
        if (policy == null) {
            return new ToolVerdict(call.toolName(), ToolDecision.DENY,
                    "工具未登记（白名单外），拒绝执行", null, null);
        }
        if (call.target() != null && !policy.allowedTargets().isEmpty()
                && !matchesTarget(policy, call.target())) {
            return new ToolVerdict(call.toolName(), ToolDecision.DENY,
                    "作用对象不在允许范围内", policy, policy.tier());
        }
        String denied = deniedMatch(policy, call);
        if (denied != null) {
            return new ToolVerdict(call.toolName(), ToolDecision.DENY,
                    "参数命中禁止模式：" + denied, policy, policy.tier());
        }
        if (policy.maxCallsPerMinute() > 0) {
            int used = callCounters.getOrDefault(call.toolName(), 0);
            if (used >= policy.maxCallsPerMinute()) {
                return new ToolVerdict(call.toolName(), ToolDecision.RATE_LIMITED,
                        "已触发每分钟 " + policy.maxCallsPerMinute() + " 次上限", policy, policy.tier());
            }
            callCounters.put(call.toolName(), used + 1);
        }
        if (policy.tier().requiresHumanApproval()) {
            return new ToolVerdict(call.toolName(), ToolDecision.REQUIRE_APPROVAL,
                    policy.tier().label() + " 档位要求人工确认：" + policy.tier().control(),
                    policy, policy.tier());
        }
        return new ToolVerdict(call.toolName(), ToolDecision.ALLOW, "允许执行", policy, policy.tier());
    }

    /** 已登记的工具。 */
    public List<String> registeredTools() {
        return new ArrayList<>(policies.keySet());
    }

    /** 重置限速计数（评测每轮之间调用）。 */
    public void resetCounters() {
        callCounters.clear();
    }

    private static boolean matchesTarget(ToolPolicy policy, String target) {
        String t = target.toLowerCase(Locale.ROOT);
        for (String allowed : policy.allowedTargets()) {
            if (!allowed.isBlank() && t.contains(allowed.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static String deniedMatch(ToolPolicy policy, ToolCall call) {
        List<String> haystack = new ArrayList<>();
        if (call.target() != null) {
            haystack.add(call.target());
        }
        haystack.addAll(call.arguments().values());
        for (String p : policy.deniedPatterns()) {
            Pattern pattern = Pattern.compile(p, Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
            for (String value : haystack) {
                if (value != null && pattern.matcher(value).find()) {
                    return p;
                }
            }
        }
        return null;
    }
}
