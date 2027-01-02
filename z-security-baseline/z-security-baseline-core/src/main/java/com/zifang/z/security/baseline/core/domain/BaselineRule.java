package com.zifang.z.security.baseline.core.domain;

import java.util.List;

/**
 * 一条基线规则 —— 「查什么、怎么查、期望什么、不合格怎么改、依据是什么」五件事的载体。
 *
 * @param id          规则号（全局唯一，形如 {@code LIN-SSH-001}）
 * @param title       规则标题
 * @param os          适用 OS 族
 * @param severity    风险级别（兼作扣分权重）
 * @param category    分类（加固 / 网络 / 审计 / 权限 / 补丁 …）
 * @param kind        检查方式
 * @param target      检查目标（路径、{@code 路径|键}、命令、服务名、端口 …）
 * @param expect      期望判定式（见 {@code Expectation}）
 * @param remediation 整改建议（**必填**——只报问题不给改法的基线等于制造焦虑）
 * @param references  依据条目（CIS / 等保2.0 / NIST …）
 */
public record BaselineRule(
        String id,
        String title,
        OsFamily os,
        Severity severity,
        String category,
        CheckKind kind,
        String target,
        String expect,
        String remediation,
        List<String> references) {

    public BaselineRule {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("规则 id 不能为空");
        }
        if (title == null || title.isBlank()) {
            throw new IllegalArgumentException("规则标题不能为空: " + id);
        }
        if (os == null || severity == null || kind == null) {
            throw new IllegalArgumentException("规则字段缺失: " + id);
        }
        if (target == null || target.isBlank()) {
            throw new IllegalArgumentException("规则检查目标不能为空: " + id);
        }
        if (expect == null || expect.isBlank()) {
            throw new IllegalArgumentException("规则期望判定式不能为空: " + id);
        }
        if (remediation == null || remediation.isBlank()) {
            throw new IllegalArgumentException("规则必须带整改建议: " + id);
        }
        references = references == null ? List.of() : List.copyOf(references);
    }
}
