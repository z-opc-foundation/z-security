package com.zifang.z.security.secret.core.domain;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 白名单策略 —— 哪些命中算已知占位 / 已知无害。
 *
 * <p>判定顺序固定：**路径白名单 &gt; 值占位符 / 规则 allowlistPatterns &gt; fingerprint 白名单**。
 * 命中任一 ⇒ finding 标 {@code ignored=true} + 原因，**仍出现在报告的「已忽略」清单里（不静默丢）**。
 *
 * @param pathPatterns         路径白名单（glob：{@code **} 任意层、{@code *} 单层内任意字符；无通配符按子串匹配）
 * @param fingerprintWhitelist 指纹白名单（SHA-256 前 12 位 hex）
 * @param placeholderPatterns  全局占位符短语（regex 列表，如 {@code \$\{[^}]*\}}、{@code (?i)example}）
 */
public record AllowlistPolicy(
        List<String> pathPatterns,
        Set<String> fingerprintWhitelist,
        List<String> placeholderPatterns) {

    public AllowlistPolicy {
        if (pathPatterns == null) {
            pathPatterns = List.of();
        }
        if (fingerprintWhitelist == null) {
            fingerprintWhitelist = Set.of();
        }
        if (placeholderPatterns == null) {
            placeholderPatterns = List.of();
        }
        pathPatterns = List.copyOf(pathPatterns);
        fingerprintWhitelist = Set.copyOf(fingerprintWhitelist);
        placeholderPatterns = List.copyOf(placeholderPatterns);
        for (String p : placeholderPatterns) {
            Pattern.compile(p);
        }
    }

    /** 空策略（不放行任何东西）。 */
    public static AllowlistPolicy empty() {
        return new AllowlistPolicy(List.of(), Set.of(), List.of());
    }

    /**
     * 判定路径是否命中路径白名单。
     *
     * @param path 目标路径
     * @return 命中的白名单条目（有则忽略）
     */
    public Optional<String> matchPath(String path) {
        if (path == null || path.isBlank()) {
            return Optional.empty();
        }
        String normalized = path.replace('\\', '/');
        for (String entry : pathPatterns) {
            if (globMatches(entry, normalized)) {
                return Optional.of(entry);
            }
        }
        return Optional.empty();
    }

    /** glob 匹配：{@code **} 匹配任意字符（含 /），{@code *} 匹配除 / 以外任意字符；无通配符按子串匹配。 */
    static boolean globMatches(String glob, String path) {
        if (glob == null || glob.isBlank()) {
            return false;
        }
        if (!glob.contains("*") && !glob.contains("?")) {
            return path.contains(glob);
        }
        StringBuilder regex = new StringBuilder("^");
        for (int i = 0; i < glob.length(); i++) {
            char c = glob.charAt(i);
            if (c == '*') {
                if (i + 1 < glob.length() && glob.charAt(i + 1) == '*') {
                    regex.append(".*");
                    i++;
                } else {
                    regex.append("[^/]*");
                }
            } else if (c == '?') {
                regex.append("[^/]");
            } else {
                regex.append(Pattern.quote(String.valueOf(c)));
            }
        }
        regex.append("$");
        return Pattern.compile(regex.toString()).matcher(path).matches();
    }
}
