package com.zifang.z.security.secret.core.domain;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * 检测规则 —— 一条凭据结构 / 熵判定。
 *
 * <p>规则形态：
 * <ul>
 *   <li><b>结构规则</b>：{@code pattern} 非空，regex 命中 ⇒ {@link Certainty#CONFIRMED_PATTERN}。
 *       若 regex 声明了捕获组 1，则<b>捕获组 1 是凭据值</b>（如连接串里只取密码段）；否则整个匹配是凭据值。</li>
 *   <li><b>熵规则</b>：{@code pattern} 为空且 {@code entropyThreshold} 非空 ⇒
 *       长度 ≥ minLength 且 Shannon 熵 ≥ threshold 的 token ⇒ {@link Certainty#SUSPECTED_ENTROPY}；
 *       **severity 最高 MEDIUM，不冒充 HIGH/CRITICAL**。</li>
 * </ul>
 *
 * <p>{@code allowlistPatterns} 是规则级的占位符白名单（如 {@code \$\{.*\}}、{@code example}、{@code changeme}）。
 *
 * @param ruleId            规则唯一 ID
 * @param name              规则名
 * @param kind              凭据类别
 * @param severity          严重级别（规则声明）
 * @param pattern           结构 regex（熵规则可空）
 * @param entropyThreshold  熵阈值（结构规则可空）
 * @param minLength         熵规则最小 token 长度（可空，缺省 32）
 * @param enabled           是否启用
 * @param allowlistPatterns 规则级占位符白名单（regex 列表）
 */
public record SecretRule(
        String ruleId,
        String name,
        SecretKind kind,
        Severity severity,
        String pattern,
        Double entropyThreshold,
        Integer minLength,
        boolean enabled,
        List<String> allowlistPatterns) {

    public SecretRule {
        if (ruleId == null || ruleId.isBlank()) {
            throw new IllegalArgumentException("规则 ruleId 不能为空");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("规则 name 不能为空: " + ruleId);
        }
        if (kind == null) {
            throw new IllegalArgumentException("规则 kind 不能为空: " + ruleId);
        }
        if (severity == null) {
            throw new IllegalArgumentException("规则 severity 不能为空: " + ruleId);
        }
        boolean hasPattern = pattern != null && !pattern.isBlank();
        if (!hasPattern && entropyThreshold == null) {
            throw new IllegalArgumentException("规则必须给出 pattern 或 entropyThreshold: " + ruleId);
        }
        if (entropyThreshold != null && (entropyThreshold <= 0 || entropyThreshold > 8)) {
            throw new IllegalArgumentException("entropyThreshold 超出合理范围 (0,8]: " + ruleId);
        }
        if (minLength != null && minLength <= 0) {
            throw new IllegalArgumentException("minLength 必须为正数: " + ruleId);
        }
        if (allowlistPatterns == null) {
            allowlistPatterns = List.of();
        }
        for (String p : allowlistPatterns) {
            Pattern.compile(p);
        }
        allowlistPatterns = List.copyOf(allowlistPatterns);
        if (hasPattern) {
            Pattern.compile(pattern);
        }
        if (pattern != null && pattern.isBlank()) {
            pattern = null;
        }
    }

    /** 是否熵规则（无结构 regex、靠熵判定）。 */
    public boolean entropyRule() {
        return (pattern == null || pattern.isBlank()) && entropyThreshold != null;
    }

    /** 结构规则：正则命中即 CONFIRMED_PATTERN。 */
    public boolean patternRule() {
        return !entropyRule();
    }

    /** 熵规则生效的阈值（缺省 4.5）。 */
    public double effectiveEntropyThreshold() {
        return entropyThreshold == null ? 4.5 : entropyThreshold;
    }

    /** 熵规则生效的最小 token 长度（缺省 32）。 */
    public int effectiveMinLength() {
        return minLength == null ? 32 : minLength;
    }

    /** 复制一份并改 enabled 开关。 */
    public SecretRule withEnabled(boolean enabled) {
        return new SecretRule(ruleId, name, kind, severity, pattern, entropyThreshold, minLength,
                enabled, new ArrayList<>(allowlistPatterns));
    }
}
