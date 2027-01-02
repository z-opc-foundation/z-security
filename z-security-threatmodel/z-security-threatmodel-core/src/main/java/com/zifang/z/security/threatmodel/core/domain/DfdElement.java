package com.zifang.z.security.threatmodel.core.domain;

/**
 * DFD 元素 —— 系统里的一个节点。
 *
 * @param id        元素号
 * @param name      名称
 * @param kind      元素类型
 * @param trusted   是否在信任边界内（外部实体与跨边界流是威胁高发区）
 * @param owner     责任方
 */
public record DfdElement(String id, String name, DfdElementKind kind, boolean trusted, String owner) {

    public DfdElement {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("元素号不能为空");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("元素名不能为空: " + id);
        }
        if (kind == null) {
            throw new IllegalArgumentException("元素类型不能为空: " + id);
        }
    }
}
