package com.zifang.z.security.cloud.core.domain;

/**
 * 检查结果状态。
 *
 * <ul>
 *   <li>{@code PASS} —— 明确满足检查项；</li>
 *   <li>{@code FAIL} —— 明确违反检查项（产出 finding）；</li>
 *   <li>{@code UNKNOWN} —— 缺字段/不可解析 ⇒ <b>不判 PASS、不计入通过率分母</b>（单列 unknownItems）。</li>
 * </ul>
 */
public enum CheckStatus {
    PASS,
    FAIL,
    UNKNOWN
}
