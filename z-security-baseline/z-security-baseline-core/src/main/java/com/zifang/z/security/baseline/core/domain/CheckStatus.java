package com.zifang.z.security.baseline.core.domain;

/**
 * 单项检查结论。
 *
 * <p>{@code UNKNOWN} 是刻意的一等公民：探针取不到事实（文件不存在、命令失败、键未配置）时判 UNKNOWN，
 * 不猜 PASS 也不猜 FAIL，也不扣分——把「判不了」如实暴露出来，比硬判一个合规更能指导整改。
 */
public enum CheckStatus {

    PASS,
    FAIL,
    UNKNOWN,
    NOT_APPLICABLE
}
