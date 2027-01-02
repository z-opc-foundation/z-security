package com.zifang.z.security.secret.core.domain;

/** 准入结论 —— 这次扫描能不能放行。 */
public enum GateVerdict {

    /** 不通过：存在未被忽略的结构命中且级别为 CRITICAL/HIGH。 */
    FAIL("不通过"),
    /** 待人工复核：没有阻断项，但仍有未被忽略的可疑项（熵可疑或 MEDIUM 以下命中）。 */
    REVIEW("待人工复核"),
    /** 通过：没有任何未被忽略的命中。 */
    PASS("通过");

    private final String label;

    GateVerdict(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
