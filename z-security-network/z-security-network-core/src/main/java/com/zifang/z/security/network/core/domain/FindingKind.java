package com.zifang.z.security.network.core.domain;

/** 审计发现类别。 */
public enum FindingKind {
    /** any → any 全放行。 */
    ANY_ALLOW_SCOPE,
    /** 互联网可达管理 / 数据面端口（或全端口）。 */
    ADMIN_PORT_EXPOSED,
    /** 源过宽（/8 或更宽，或 0.0.0.0/0）放行非公共服务端口。 */
    OVERLY_BROAD_SOURCE,
    /** 被前序规则完全遮蔽 ⇒ 永不命中。 */
    SHADOWED_RULE,
    /** 与前序规则同匹配同动作的冗余规则。 */
    REDUNDANT_RULE,
    /** 放行规则未开日志。 */
    NO_LOG_ON_ALLOW,
    /** 规则表缺省策略未声明（UNKNOWN）或声明为允许。 */
    MISSING_DEFAULT_DENY,
    /** 分段策略禁用的区域对之间存在放行。 */
    SEGMENTATION_VIOLATION,
    /** 必需通路缺失（配置缺口，不是安全漏洞）。 */
    REQUIRED_FLOW_MISSING,
    /** 规则引用了未登记区域或无法判定的值。 */
    UNSUPPORTED_VALUE
}
