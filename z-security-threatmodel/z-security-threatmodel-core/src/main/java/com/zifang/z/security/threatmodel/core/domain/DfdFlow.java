package com.zifang.z.security.threatmodel.core.domain;

/**
 * DFD 数据流 —— 「谁把什么交给谁」。
 *
 * @param id              流号
 * @param from            源元素号
 * @param to              目标元素号
 * @param data            数据内容说明
 * @param protocol        传输协议
 * @param crossesBoundary 是否跨越信任边界（外部实体进出、内外网之间）
 * @param encrypted       是否已加密传输
 */
public record DfdFlow(
        String id,
        String from,
        String to,
        String data,
        String protocol,
        boolean crossesBoundary,
        boolean encrypted) {

    public DfdFlow {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("流号不能为空");
        }
        if (from == null || from.isBlank() || to == null || to.isBlank()) {
            throw new IllegalArgumentException("数据流两端不能为空: " + id);
        }
        if (data == null || data.isBlank()) {
            throw new IllegalArgumentException("数据流内容不能为空: " + id);
        }
    }
}
