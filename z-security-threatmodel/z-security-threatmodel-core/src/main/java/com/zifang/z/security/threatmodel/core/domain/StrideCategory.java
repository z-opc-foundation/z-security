package com.zifang.z.security.threatmodel.core.domain;

/**
 * STRIDE 威胁类别 —— 六类攻击者视角。
 */
public enum StrideCategory {

    SPOOFING("假冒", "冒充他人身份"),
    TAMPERING("篡改", "修改数据或代码"),
    REPUDIATION("抵赖", "否认已执行的操作"),
    INFORMATION_DISCLOSURE("信息泄露", "未授权访问信息"),
    DENIAL_OF_SERVICE("拒绝服务", "阻止合法访问"),
    ELEVATION_OF_PRIVILEGE("权限提升", "获取更高权限");

    private final String label;
    private final String description;

    StrideCategory(String label, String description) {
        this.label = label;
        this.description = description;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 一句话描述。 */
    public String description() {
        return description;
    }
}
