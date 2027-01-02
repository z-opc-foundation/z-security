package com.zifang.z.security.forensics.core.domain;

/** 证据类型。 */
public enum EvidenceType {

    FILE("文件"),
    DIRECTORY("目录清单"),
    PROCESS("进程快照"),
    NETWORK("网络快照"),
    MEMORY("内存镜像"),
    LOG("日志片段");

    private final String label;

    EvidenceType(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
