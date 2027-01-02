package com.zifang.z.security.secret.core.domain;

/** 凭据类别 —— 规则声明命中属于哪一类凭据。 */
public enum SecretKind {

    /** 云厂商访问密钥（如 AWS AccessKeyId）。 */
    CLOUD_ACCESS_KEY("云访问密钥"),
    /** 第三方 API Key（Google / Stripe 等）。 */
    API_KEY("API Key"),
    /** 访问令牌（GitHub PAT / Slack token / npm token / JWT 等）。 */
    ACCESS_TOKEN("访问令牌"),
    /** 硬编码口令 / 连接串里的密码。 */
    PASSWORD("口令"),
    /** 私钥文件头（PEM）。 */
    PRIVATE_KEY("私钥"),
    /** JSON Web Token。 */
    JWT("JWT"),
    /** 数据库 / 中间件连接串。 */
    CONNECTION_STRING("连接串"),
    /** 通用高熵串（仅靠熵判可疑）。 */
    GENERIC("通用高熵");

    private final String label;

    SecretKind(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
