package com.zifang.z.security.cloud.core.domain;

/**
 * 检查项种类（CSPM 配置检查 + CIEM 权限治理 + 报告回显）。
 *
 * <p>每一条 {@code AuditEntry} 都带 kind 与 {@link CheckStatus}：PASS（明确满足）/ FAIL（明确违反）/
 * UNKNOWN（缺字段无法判定）。<b>缺字段 ≠ 合规</b>。
 */
public enum CheckKind {

    /** 管理员通配权限（*:* / Action:"*" / Resource:"*"）。 */
    ANY_ADMIN_PERMISSION,
    /** 根账号未开 MFA。 */
    ROOT_ACCOUNT_NO_MFA,
    /** 非根 IAM 主体（USER）未开 MFA。 */
    PRINCIPAL_NO_MFA,
    /** Access Key 长期未轮换（> 90 天）。 */
    ACCESS_KEY_STALE,
    /** 策略过宽（前缀通配动作，如 s3:* / ec2:Describe*）。 */
    OVERLY_PERMISSIVE_POLICY,
    /** ROLE 信任域为 *（任何人可 assume）。 */
    ROLE_TRUST_WILDCARD,
    /** CIEM：已授予但实际调用记录里未出现（过度授权）。 */
    UNUSED_PERMISSION,
    /** 对象存储公网 ACL 或未开 public access block。 */
    PUBLIC_STORAGE_BUCKET,
    /** 存储未启用加密。 */
    STORAGE_NO_ENCRYPTION,
    /** 存储未开访问日志。 */
    STORAGE_NO_LOGGING,
    /** 安全组 0.0.0.0/0 开放管理/数据端口。 */
    SECURITY_GROUP_ADMIN_PORT_EXPOSED,
    /** 安全组对 0.0.0.0/0 全端口/全协议开放。 */
    SECURITY_GROUP_ALL_PORTS_OPEN,
    /** 安全组对 0.0.0.0/0 开放非管理端口（80/443 记 INFO，其余记 LOW）。 */
    SECURITY_GROUP_OPEN_TO_WORLD,
    /** Pod privileged。 */
    POD_PRIVILEGED,
    /** Pod 使用宿主网络/宿主 PID 等宿主命名空间。 */
    POD_HOST_NAMESPACE,
    /** Pod allowPrivilegeEscalation=true。 */
    POD_PRIVILEGE_ESCALATION,
    /** Pod 镜像使用 :latest（或无 tag）。 */
    POD_LATEST_TAG,
    /** Pod 未设置资源 limits。 */
    POD_NO_RESOURCE_LIMITS,
    /** Pod 未强制 runAsNonRoot。 */
    POD_RUN_AS_ROOT,
    /** 资源缺少 owner 标签。 */
    MISSING_OWNER_TAG,
    /** 缺字段/不可解析 ⇒ 无法判定（不做合规假设）。 */
    UNKNOWN_CONFIG
}
