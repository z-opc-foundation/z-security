package com.zifang.z.security.threatmodel.core.domain;

import java.util.List;

/**
 * 数据流图 —— 系统的形状。
 *
 * @param name     系统名
 * @param elements 元素列表
 * @param flows    数据流列表
 */
public record Dfd(String name, List<DfdElement> elements, List<DfdFlow> flows) {

    public Dfd {
        elements = elements == null ? List.of() : List.copyOf(elements);
        flows = flows == null ? List.of() : List.copyOf(flows);
    }

    /**
     * 按元素号取元素。
     *
     * @param id 元素号
     * @return 元素（找不到返回空）
     */
    public java.util.Optional<DfdElement> element(String id) {
        return elements.stream().filter(e -> e.id().equals(id)).findFirst();
    }

    /** 跨信任边界的数据流。 */
    public List<DfdFlow> boundaryFlows() {
        return flows.stream().filter(DfdFlow::crossesBoundary).toList();
    }
}
