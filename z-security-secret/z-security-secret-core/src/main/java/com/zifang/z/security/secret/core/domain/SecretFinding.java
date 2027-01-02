package com.zifang.z.security.secret.core.domain;

/**
 * 凭据命中发现 —— **永不携带凭据原文**。
 *
 * <p>证据口径：
 * <ul>
 *   <li>{@code maskedValue}：掩码值（前 4 + {@code *} + 后 4；长度不足 8 全 {@code *}）；</li>
 *   <li>{@code fingerprint}：SHA-256 的前 12 位 hex，仅用于同值判重 / 白名单比对；</li>
 *   <li>{@code contextMasked}：整行里把命中区段替换成掩码后的上下文；</li>
 *   <li>{@code verified}：恒为 {@code false} —— 结构命中，未联网验证有效性。</li>
 * </ul>
 *
 * @param findingId    发现 ID（路径 + 指纹派生，稳定可复现）
 * @param path         目标路径
 * @param line         行号（1-based）
 * @param column       列号（1-based）
 * @param ruleId       命中的规则 ID
 * @param kind         凭据类别
 * @param severity     严重级别
 * @param certainty    确定性（CONFIRMED_PATTERN / SUSPECTED_ENTROPY）
 * @param maskedValue  掩码值
 * @param fingerprint  SHA-256 前 12 位 hex
 * @param contextMasked 掩码后的整行上下文
 * @param verified     是否联网验证（恒 false）
 * @param ignored      是否被白名单忽略
 * @param ignoreReason 忽略原因（未忽略时为 null）
 * @param duplicates   同文件同指纹的额外重复次数（去重后被合并的行数）
 * @param note         固定说明文案
 */
public record SecretFinding(
        String findingId,
        String path,
        int line,
        int column,
        String ruleId,
        SecretKind kind,
        Severity severity,
        Certainty certainty,
        String maskedValue,
        String fingerprint,
        String contextMasked,
        boolean verified,
        boolean ignored,
        String ignoreReason,
        int duplicates,
        String note) {

    /** 固定说明文案：所有 finding 都是结构命中，不联网验证有效性。 */
    public static final String NOT_VERIFIED_NOTE = "结构命中，未联网验证有效性";

    public SecretFinding {
        if (findingId == null || findingId.isBlank()) {
            throw new IllegalArgumentException("findingId 不能为空");
        }
        if (path == null || path.isBlank()) {
            throw new IllegalArgumentException("path 不能为空: " + findingId);
        }
        if (ruleId == null || ruleId.isBlank()) {
            throw new IllegalArgumentException("ruleId 不能为空: " + findingId);
        }
        if (kind == null || severity == null || certainty == null) {
            throw new IllegalArgumentException("kind / severity / certainty 不能为空: " + findingId);
        }
        if (maskedValue == null) {
            throw new IllegalArgumentException("maskedValue 不能为空: " + findingId);
        }
        if (fingerprint == null || fingerprint.isBlank()) {
            throw new IllegalArgumentException("fingerprint 不能为空: " + findingId);
        }
        if (note == null || note.isBlank()) {
            note = NOT_VERIFIED_NOTE;
        }
    }

    /** 是否阻断项：未忽略 + 结构命中 + CRITICAL/HIGH。 */
    public boolean blocking() {
        return !ignored && certainty == Certainty.CONFIRMED_PATTERN && severity.blockingLevel();
    }

    /** 额外重复次数 +1。 */
    public SecretFinding withDuplicates(int duplicates) {
        return new SecretFinding(findingId, path, line, column, ruleId, kind, severity, certainty,
                maskedValue, fingerprint, contextMasked, verified, ignored, ignoreReason, duplicates, note);
    }
}
