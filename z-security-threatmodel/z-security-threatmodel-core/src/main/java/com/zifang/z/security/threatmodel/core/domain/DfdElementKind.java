package com.zifang.z.security.threatmodel.core.domain;

/**
 * DFD 元素类型。
 */
public enum DfdElementKind {

    /** 处理过程（会改变数据的应用或服务）。 */
    PROCESS("处理过程"),

    /** 数据存储（落库、落盘、落缓存）。 */
    DATA_STORE("数据存储"),

    /** 外部实体（用户、外部系统、第三方）。 */
    EXTERNAL_ENTITY("外部实体");

    private final String label;

    DfdElementKind(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
