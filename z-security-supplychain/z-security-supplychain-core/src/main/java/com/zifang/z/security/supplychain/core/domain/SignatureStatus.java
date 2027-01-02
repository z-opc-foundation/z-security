package com.zifang.z.security.supplychain.core.domain;

/** 签名与摘要的核对结论。 */
public enum SignatureStatus {

    /** 验签通过：签名有效且摘要对得上。 */
    VERIFIED("验签通过"),
    /** 验签失败：签名对不上内容。 */
    INVALID("验签失败"),
    /** 无签名：制品根本没签。 */
    UNSIGNED("未签名"),
    /** 无法验证：缺公钥、算法不认识、签名格式坏了——**不等于没签**。 */
    UNVERIFIABLE("无法验证");

    private final String label;

    SignatureStatus(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否确认为有效签名。 */
    public boolean verified() {
        return this == VERIFIED;
    }
}
