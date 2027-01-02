package com.zifang.z.security.supplychain.core.domain;

/**
 * 摘要核对结论。
 *
 * <p>与签名结论**分开枚举**——「没给期望摘要」和「没签名」是两件事，
 * 混用同一个枚举会让人以为「摘要没对上」和「没签名」一样严重。
 */
public enum DigestStatus {

    /** 一致：实际摘要与期望摘要相同。 */
    VERIFIED("摘要一致"),
    /** 不一致：实际摘要与期望摘要不同——制品被换过或构建过程不可信。 */
    MISMATCH("摘要不一致"),
    /** 未提供：没有期望摘要可比。 */
    NOT_PROVIDED("未提供期望摘要"),
    /** 无法核对：摘要算法不认识。 */
    UNVERIFIABLE("无法核对");

    private final String label;

    DigestStatus(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否确认为一致。 */
    public boolean verified() {
        return this == VERIFIED;
    }
}
