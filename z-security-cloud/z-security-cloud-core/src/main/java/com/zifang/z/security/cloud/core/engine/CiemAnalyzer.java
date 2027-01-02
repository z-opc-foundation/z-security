package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.AuditEntry;
import com.zifang.z.security.cloud.core.domain.CheckKind;
import com.zifang.z.security.cloud.core.domain.CheckStatus;
import com.zifang.z.security.cloud.core.domain.CloudResource;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;
import com.zifang.z.security.cloud.core.domain.IamPolicy;
import com.zifang.z.security.cloud.core.domain.IamPrincipal;
import com.zifang.z.security.cloud.core.domain.PrincipalType;
import com.zifang.z.security.cloud.core.domain.ResourceType;
import com.zifang.z.security.cloud.core.domain.Severity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * CIEM 权限治理分析器 —— 静态分析 IAM 主体的策略声明 × 实际调用记录（如提供）。
 *
 * <p><b>核心口径</b>
 * <ol>
 *   <li>通配符判定：{@code *} / {@code *:*} ⇒ {@link CheckKind#ANY_ADMIN_PERMISSION} CRITICAL；
 *       前缀通配（{@code s3:*}、{@code ec2:Describe*}、{@code *:GetObject}）与 {@code Resource:"*"}
 *       ⇒ {@link CheckKind#OVERLY_PERMISSIVE_POLICY} HIGH；无法解析的动作 ⇒ UNKNOWN（{@code UNKNOWN_CONFIG}）。</li>
 *   <li><b>授予 ≠ 使用</b>：只有提供了该 principal 的调用记录才评估「未使用/过度授权」；
 *       无记录 ⇒ {@code UNUSED_PERMISSION} 记 <b>UNKNOWN</b>并列入 {@code unassessable}
 *       —— <b>不把「没记录」当「没用」，也不当「安全」</b>。</li>
 *   <li>最小权限建议：有记录的 principal 给出 suggestedActions（实际调用且被授予的动作）与 dropActions；
 *       无记录的不自动剪裁，只提示人工核对。</li>
 * </ol>
 */
public final class CiemAnalyzer {

    public static final String ID_ROOT_MFA = "CIEM-01";
    public static final String ID_PRINCIPAL_MFA = "CIEM-02";
    public static final String ID_ACCESS_KEY_STALE = "CIEM-03";
    public static final String ID_ANY_ADMIN = "CIEM-04";
    public static final String ID_OVERLY_PERMISSIVE = "CIEM-05";
    public static final String ID_TRUST_WILDCARD = "CIEM-06";
    public static final String ID_UNUSED = "CIEM-07";
    public static final String ID_UNKNOWN_CONFIG = "CIEM-08";

    /** Access Key 轮换阈值（天）。 */
    public static final int ACCESS_KEY_MAX_AGE_DAYS = 90;

    /** 单条动作分类。 */
    enum ActionType { ADMIN, WILDCARD, EXACT, UNPARSEABLE }

    /** 一次 CIEM 分析的完整结果。 */
    public record Analysis(
            List<AuditEntry> entries,
            List<Map<String, Object>> principalViews,
            List<Map<String, Object>> unassessable,
            List<Map<String, Object>> suggestedPolicies,
            Set<String> riskyRoleIds) {

        public Analysis {
            entries = entries == null ? List.of() : List.copyOf(entries);
            principalViews = principalViews == null ? List.of() : List.copyOf(principalViews);
            unassessable = unassessable == null ? List.of() : List.copyOf(unassessable);
            suggestedPolicies = suggestedPolicies == null ? List.of() : List.copyOf(suggestedPolicies);
            riskyRoleIds = riskyRoleIds == null ? Set.of() : Set.copyOf(riskyRoleIds);
        }

        /** 供 CloudAuditReport.ciem 使用的总览 Map。 */
        public Map<String, Object> toView() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("assessed", principalViews.stream().filter(v -> Boolean.TRUE.equals(v.get("assessable"))).count());
            out.put("unassessableCount", unassessable.size());
            out.put("unassessable", unassessable);
            out.put("principals", principalViews);
            out.put("suggestedPolicies", suggestedPolicies);
            out.put("note", "CIEM 只基于快照中的策略声明与实际调用记录静态对比；未提供记录的主体不判未使用（记 UNKNOWN / unassessable）");
            return out;
        }
    }

    /** 分析整份快照里的 IAM 资源。 */
    public Analysis analyze(CloudSnapshot snapshot) {
        List<IamPrincipal> principals = new ArrayList<>();
        for (CloudResource r : snapshot.resources()) {
            if (r.type() == ResourceType.IAM) {
                principals.add(CloudSpecParser.parsePrincipal(r));
            }
        }
        return analyze(principals, snapshot.usage(), snapshot.usagePresent());
    }

    /**
     * 分析主体列表。
     *
     * @param principals   主体列表
     * @param usage        调用记录（principalId → 实际调用动作）
     * @param usagePresent 是否提供了调用记录
     * @return 分析结果
     */
    public Analysis analyze(List<IamPrincipal> principals, Map<String, List<String>> usage, boolean usagePresent) {
        List<AuditEntry> entries = new ArrayList<>();
        List<Map<String, Object>> views = new ArrayList<>();
        List<Map<String, Object>> unassessable = new ArrayList<>();
        List<Map<String, Object>> suggestions = new ArrayList<>();
        Set<String> riskyRoles = new LinkedHashSet<>();

        for (IamPrincipal p : principals) {
            analyzePrincipal(p, usage, usagePresent, entries, views, unassessable, suggestions, riskyRoles);
        }
        return new Analysis(entries, views, unassessable, suggestions, riskyRoles);
    }

    private void analyzePrincipal(IamPrincipal p, Map<String, List<String>> usage, boolean usagePresent,
                                  List<AuditEntry> entries, List<Map<String, Object>> views,
                                  List<Map<String, Object>> unassessable, List<Map<String, Object>> suggestions,
                                  Set<String> riskyRoles) {
        String rid = p.id();
        String type = PrincipalType.ROOT.name();
        PrincipalType pt = p.type();
        if (pt == null) {
            // 缺 principalType：记 UNKNOWN，仍继续做可做的策略检查（不因缺一个字段就跳过全部）
            entries.add(new AuditEntry(ID_UNKNOWN_CONFIG, CheckKind.UNKNOWN_CONFIG, Severity.INFO, rid,
                    "IAM", CheckStatus.UNKNOWN, "principalType 字段缺失/不可解析，无法判定主体类型（不判合规）",
                    "在快照中补齐 principalType（ROOT/USER/ROLE/SERVICE_ACCOUNT）", true));
        } else {
            type = pt.name();
        }

        // --- MFA
        if (pt == PrincipalType.ROOT) {
            if (p.mfaEnabled() == null) {
                entries.add(new AuditEntry(ID_ROOT_MFA, CheckKind.ROOT_ACCOUNT_NO_MFA, Severity.CRITICAL, rid,
                        "IAM", CheckStatus.UNKNOWN, "mfaEnabled 字段缺失，不判合规", "补齐 mfaEnabled 字段后复核", true));
            } else if (!p.mfaEnabled()) {
                entries.add(new AuditEntry(ID_ROOT_MFA, CheckKind.ROOT_ACCOUNT_NO_MFA, Severity.CRITICAL, rid,
                        "IAM", CheckStatus.FAIL, "根账号 mfaEnabled=false", "立即为根账号启用 MFA", true));
            } else {
                entries.add(new AuditEntry(ID_ROOT_MFA, CheckKind.ROOT_ACCOUNT_NO_MFA, Severity.CRITICAL, rid,
                        "IAM", CheckStatus.PASS, "根账号 mfaEnabled=true", "保持", true));
            }
        } else if (pt == PrincipalType.USER) {
            if (p.mfaEnabled() == null) {
                entries.add(new AuditEntry(ID_PRINCIPAL_MFA, CheckKind.PRINCIPAL_NO_MFA, Severity.HIGH, rid,
                        "IAM", CheckStatus.UNKNOWN, "mfaEnabled 字段缺失，不判合规", "补齐 mfaEnabled 字段后复核", true));
            } else if (!p.mfaEnabled()) {
                entries.add(new AuditEntry(ID_PRINCIPAL_MFA, CheckKind.PRINCIPAL_NO_MFA, Severity.HIGH, rid,
                        "IAM", CheckStatus.FAIL, "IAM 用户 mfaEnabled=false", "为 IAM 用户启用 MFA", true));
            } else {
                entries.add(new AuditEntry(ID_PRINCIPAL_MFA, CheckKind.PRINCIPAL_NO_MFA, Severity.HIGH, rid,
                        "IAM", CheckStatus.PASS, "IAM 用户 mfaEnabled=true", "保持", true));
            }
        }

        // --- Access Key 时效（ROOT / USER 有长期密钥）
        if (pt == PrincipalType.ROOT || pt == PrincipalType.USER) {
            Integer age = p.accessKeyAgeDays();
            if (age == null) {
                entries.add(new AuditEntry(ID_ACCESS_KEY_STALE, CheckKind.ACCESS_KEY_STALE, Severity.HIGH, rid,
                        "IAM", CheckStatus.UNKNOWN, "accessKeyAgeDays 字段缺失，不判合规",
                        "补齐 accessKeyAgeDays 字段后复核", true));
            } else if (age < 0) {
                entries.add(new AuditEntry(ID_ACCESS_KEY_STALE, CheckKind.ACCESS_KEY_STALE, Severity.HIGH, rid,
                        "IAM", CheckStatus.FAIL, "accessKeyAgeDays=" + age + "（非法负值）",
                        "核对密钥创建时间并尽快轮换", true));
            } else if (age > ACCESS_KEY_MAX_AGE_DAYS) {
                entries.add(new AuditEntry(ID_ACCESS_KEY_STALE, CheckKind.ACCESS_KEY_STALE, Severity.HIGH, rid,
                        "IAM", CheckStatus.FAIL, "accessKeyAgeDays=" + age + "（>" + ACCESS_KEY_MAX_AGE_DAYS + " 天未轮换）",
                        "轮换 access key（阈值 " + ACCESS_KEY_MAX_AGE_DAYS + " 天），优先改用临时凭证", true));
            } else {
                entries.add(new AuditEntry(ID_ACCESS_KEY_STALE, CheckKind.ACCESS_KEY_STALE, Severity.HIGH, rid,
                        "IAM", CheckStatus.PASS, "accessKeyAgeDays=" + age + "（≤" + ACCESS_KEY_MAX_AGE_DAYS + " 天）",
                        "保持", true));
            }
        }

        // --- ROLE 信任域
        if (pt == PrincipalType.ROLE) {
            if (p.trustWildcard()) {
                entries.add(new AuditEntry(ID_TRUST_WILDCARD, CheckKind.ROLE_TRUST_WILDCARD, Severity.CRITICAL, rid,
                        "IAM", CheckStatus.FAIL,
                        "trustPrincipal=" + p.trustPrincipal() + ", assumeFromAny=" + p.assumeFromAny()
                                + "（任意主体可 assume）",
                        "把信任域收敛到具体账号/服务 principal，并加 ExternalId / 条件键", true));
                riskyRoles.add(rid);
            } else if (p.trustPrincipal() == null || p.trustPrincipal().isBlank()) {
                if (Boolean.TRUE.equals(p.assumeFromAny())) {
                    // 上面已覆盖；此处仅防御
                    entries.add(new AuditEntry(ID_TRUST_WILDCARD, CheckKind.ROLE_TRUST_WILDCARD, Severity.CRITICAL, rid,
                            "IAM", CheckStatus.FAIL, "assumeFromAny=true", "收敛信任域", true));
                } else {
                    entries.add(new AuditEntry(ID_TRUST_WILDCARD, CheckKind.ROLE_TRUST_WILDCARD, Severity.CRITICAL, rid,
                            "IAM", CheckStatus.UNKNOWN, "trustPrincipal 字段缺失，不判合规",
                            "补齐 trustPrincipal 字段后复核", true));
                }
            } else {
                entries.add(new AuditEntry(ID_TRUST_WILDCARD, CheckKind.ROLE_TRUST_WILDCARD, Severity.CRITICAL, rid,
                        "IAM", CheckStatus.PASS, "trustPrincipal=" + p.trustPrincipal(), "保持", true));
            }
        }

        // --- 策略检查（ROOT 隐式全权，不按 policies 判定）
        Set<String> granted = new LinkedHashSet<>();
        List<String> wildcardGrants = new ArrayList<>();
        List<String> overBroadHits = new ArrayList<>();
        List<String> unparseable = new ArrayList<>();
        if (pt != PrincipalType.ROOT) {
            if (!p.policiesDeclared()) {
                entries.add(new AuditEntry(ID_UNKNOWN_CONFIG, CheckKind.UNKNOWN_CONFIG, Severity.INFO, rid,
                        "IAM", CheckStatus.UNKNOWN, "policies 字段缺失，无法判定权限范围（不判合规）",
                        "在快照中补齐 policies 字段后复核", true));
            } else {
                boolean adminHit = false;
                for (IamPolicy policy : p.policies()) {
                    for (String raw : policy.actions()) {
                        if (raw == null || raw.isBlank()) {
                            unparseable.add(policy.name() + ":(空动作)");
                            continue;
                        }
                        String action = raw.trim();
                        ActionType t = classify(action);
                        switch (t) {
                            case ADMIN -> {
                                adminHit = true;
                                granted.add(action);
                                wildcardGrants.add(action);
                            }
                            case WILDCARD -> {
                                granted.add(action);
                                wildcardGrants.add(action);
                                overBroadHits.add(action + "（前缀通配，策略 " + policy.name() + "）");
                            }
                            case EXACT -> {
                                granted.add(action);
                                if (policy.wildcardResource()) {
                                    overBroadHits.add(action + "（Resource:\"*\"，策略 " + policy.name() + "）");
                                }
                            }
                            case UNPARSEABLE -> unparseable.add(policy.name() + ":" + action);
                        }
                    }
                }
                if (adminHit) {
                    entries.add(new AuditEntry(ID_ANY_ADMIN, CheckKind.ANY_ADMIN_PERMISSION, Severity.CRITICAL, rid,
                            "IAM", CheckStatus.FAIL, "策略含通配管理员动作（*:* 或 Action:\"*\"）",
                            "移除管理员通配动作，按最小必要权限拆分策略", true));
                    riskyRoles.add(rid);
                } else {
                    entries.add(new AuditEntry(ID_ANY_ADMIN, CheckKind.ANY_ADMIN_PERMISSION, Severity.CRITICAL, rid,
                            "IAM", CheckStatus.PASS, "策略不含 *:* / Action:\"*\"", "保持", true));
                }
                if (!overBroadHits.isEmpty()) {
                    entries.add(new AuditEntry(ID_OVERLY_PERMISSIVE, CheckKind.OVERLY_PERMISSIVE_POLICY, Severity.HIGH, rid,
                            "IAM", CheckStatus.FAIL, String.join("; ", overBroadHits),
                            "把通配动作收敛为具体动作，并限定资源 ARN（避免 Resource:\"*\"）", true));
                    if (rid.startsWith("role")) {
                        riskyRoles.add(rid);
                    }
                } else {
                    entries.add(new AuditEntry(ID_OVERLY_PERMISSIVE, CheckKind.OVERLY_PERMISSIVE_POLICY, Severity.HIGH, rid,
                            "IAM", CheckStatus.PASS, "策略无前缀通配动作 / 无 Resource:\"*\"", "保持", true));
                }
                if (!unparseable.isEmpty()) {
                    entries.add(new AuditEntry(ID_UNKNOWN_CONFIG, CheckKind.UNKNOWN_CONFIG, Severity.INFO, rid,
                            "IAM", CheckStatus.UNKNOWN, "策略动作无法解析（计 UNKNOWN）: " + unparseable,
                            "把动作写成 service:Action 形式（或 *:* / service:*），重新评估", true));
                }
            }
        }

        // --- 授予 vs 实际使用
        List<String> usedList = usagePresent ? usage.get(rid) : null;
        boolean assessable = pt != PrincipalType.ROOT && usedList != null;
        List<String> usedNormalized = new ArrayList<>();
        if (usedList != null) {
            for (String a : usedList) {
                usedNormalized.add(a.trim().toLowerCase(Locale.ROOT));
            }
        }
        List<String> fullyUnused = new ArrayList<>();
        List<String> overBroad = new ArrayList<>();
        List<String> overBroadGrantKeys = new ArrayList<>();
        List<String> suggested = new ArrayList<>();

        if (pt != PrincipalType.ROOT) {
            if (usedList == null) {
                // 未提供该 principal 的调用记录 ⇒ 不判未使用，也不视为安全
                String reason = usagePresent
                        ? "调用记录中未覆盖该 principal，无法评估使用情况（不判未使用，也不视为安全）；建议人工核对"
                        : "未提供调用记录，无法评估使用情况（不判未使用，也不视为安全）；建议人工核对";
                entries.add(new AuditEntry(ID_UNUSED, CheckKind.UNUSED_PERMISSION, Severity.HIGH, rid,
                        "IAM", CheckStatus.UNKNOWN, reason, "提供该 principal 的实际调用记录后复核，或人工核对权限必要性", true));
                Map<String, Object> u = new LinkedHashMap<>();
                u.put("principalId", rid);
                u.put("reason", reason);
                unassessable.add(u);
            } else {
                Set<String> usedSet = new TreeSet<>(usedNormalized);
                Set<String> usedCovered = new TreeSet<>();
                for (String grant : granted) {
                    ActionType t = classify(grant);
                    if (t == ActionType.EXACT) {
                        if (usedSet.contains(grant.toLowerCase(Locale.ROOT))) {
                            usedCovered.add(grant);
                        } else {
                            fullyUnused.add(grant);
                        }
                    } else {
                        Pattern pat = globPattern(grant);
                        List<String> matched = new ArrayList<>();
                        for (String u : usedSet) {
                            if (pat.matcher(u).matches()) {
                                matched.add(u);
                            }
                        }
                        if (matched.isEmpty()) {
                            fullyUnused.add(grant);
                        } else {
                            overBroad.add(grant + "（实际仅调用 " + matched + "）");
                            overBroadGrantKeys.add(grant);
                            // 最小权限建议：保留「实际调用到的」具体动作，而不是保留通配本身
                            usedCovered.addAll(matched);
                        }
                    }
                }
                if (!fullyUnused.isEmpty() || !overBroad.isEmpty()) {
                    List<String> parts = new ArrayList<>();
                    if (!fullyUnused.isEmpty()) {
                        parts.add("完全未使用: " + fullyUnused);
                    }
                    if (!overBroad.isEmpty()) {
                        parts.add("通配过宽（授予远超使用）: " + overBroad);
                    }
                    entries.add(new AuditEntry(ID_UNUSED, CheckKind.UNUSED_PERMISSION, Severity.HIGH, rid,
                            "IAM", CheckStatus.FAIL, String.join("；", parts),
                            "按实际调用收敛为最小权限（建议保留 " + usedCovered + "）", true));
                } else {
                    entries.add(new AuditEntry(ID_UNUSED, CheckKind.UNUSED_PERMISSION, Severity.HIGH, rid,
                            "IAM", CheckStatus.PASS, "已授予动作均有实际调用记录", "保持", true));
                }
                suggested.addAll(usedCovered);
            }

            Map<String, Object> sp = new LinkedHashMap<>();
            sp.put("principalId", rid);
            sp.put("assessable", assessable);
            if (assessable) {
                List<String> drop = new ArrayList<>(fullyUnused);
                drop.addAll(overBroadGrantKeys);
                sp.put("suggestedActions", new ArrayList<>(suggested));
                sp.put("dropActions", drop);
                List<String> outside = new ArrayList<>();
                for (String u : new TreeSet<>(usedNormalized)) {
                    boolean matchedByGrant = granted.stream().anyMatch(g -> {
                        ActionType t = classify(g);
                        return t == ActionType.EXACT
                                ? g.equalsIgnoreCase(u) : globPattern(g).matcher(u).matches();
                    });
                    if (!matchedByGrant) {
                        outside.add(u);
                    }
                }
                sp.put("usedOutsideGrants", outside);
                sp.put("note", "suggestedActions = 实际调用且被授予的动作；dropActions = 未使用或过宽的通配授予"
                        + (outside.isEmpty() ? "" : "；另有调用超出授予范围（见 usedOutsideGrants），请复核记录与授予"));
            } else {
                sp.put("suggestedActions", List.of());
                sp.put("dropActions", List.of());
                sp.put("usedOutsideGrants", List.of());
                sp.put("note", "未提供调用记录，不自动剪裁；建议人工核对该主体的权限必要性");
            }
            suggestions.add(sp);
        }

        Map<String, Object> view = new LinkedHashMap<>();
        view.put("principalId", rid);
        view.put("type", type);
        view.put("mfaEnabled", p.mfaEnabled());
        view.put("accessKeyAgeDays", p.accessKeyAgeDays());
        view.put("trustPrincipal", p.trustPrincipal());
        view.put("grantedActions", new ArrayList<>(granted));
        view.put("usedActions", usedList == null ? null : new ArrayList<>(new TreeSet<>(usedNormalized)));
        view.put("assessable", assessable);
        view.put("unusedGrants", fullyUnused);
        view.put("overBroadGrants", overBroad);
        view.put("usedOutsideGrants", assessable ? suggestions.get(suggestions.size() - 1).get("usedOutsideGrants") : List.of());
        views.add(view);
    }

    /** 动作分类。 */
    static ActionType classify(String raw) {
        if (raw == null) {
            return ActionType.UNPARSEABLE;
        }
        String a = raw.trim().toLowerCase(Locale.ROOT);
        if (a.isEmpty()) {
            return ActionType.UNPARSEABLE;
        }
        if ("*".equals(a) || "*:*".equals(a)) {
            return ActionType.ADMIN;
        }
        int colon = a.indexOf(':');
        if (colon <= 0 || colon == a.length() - 1 || a.indexOf(':', colon + 1) >= 0) {
            return ActionType.UNPARSEABLE;
        }
        String service = a.substring(0, colon);
        String op = a.substring(colon + 1);
        if (service.contains(" ") || op.contains(" ")) {
            return ActionType.UNPARSEABLE;
        }
        if ("*".equals(service) || op.contains("*") || op.contains("?")) {
            return ActionType.WILDCARD;
        }
        return ActionType.EXACT;
    }

    /** 通配动作转正则（* ⇒ .*，? ⇒ .；小写匹配）。 */
    static Pattern globPattern(String action) {
        StringBuilder regex = new StringBuilder();
        for (char c : action.trim().toLowerCase(Locale.ROOT).toCharArray()) {
            if (c == '*') {
                regex.append(".*");
            } else if (c == '?') {
                regex.append('.');
            } else {
                regex.append(Pattern.quote(String.valueOf(c)));
            }
        }
        return Pattern.compile(regex.toString());
    }
}
