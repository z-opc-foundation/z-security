package com.zifang.z.security.network.core.domain;

/** 规则首条命中匹配结果（/match 端点与内部共用）。 */
public record MatchResult(String input, String matchedRuleId, RuleAction action,
                          java.util.List<String> logRuleIds, String defaultPolicy, String note) {

    public java.util.Map<String, Object> toView() {
        java.util.Map<String, Object> view = new java.util.LinkedHashMap<>();
        view.put("input", input);
        view.put("matchedRuleId", matchedRuleId);
        view.put("action", action == null ? null : action.name());
        view.put("logRuleIds", logRuleIds);
        view.put("defaultPolicy", defaultPolicy);
        view.put("note", note);
        return view;
    }
}
