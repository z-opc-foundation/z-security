package com.zifang.z.security.llm.core.domain;

import java.util.Map;

/**
 * 一次工具调用请求。
 *
 * @param toolName   工具名
 * @param target     作用对象（路径 / URL / 表名 / 收件人）
 * @param arguments  参数
 * @param sessionId  会话号（限速按会话计数）
 */
public record ToolCall(
        String toolName,
        String target,
        Map<String, String> arguments,
        String sessionId) {

    public ToolCall {
        if (toolName == null || toolName.isBlank()) {
            throw new IllegalArgumentException("工具名不能为空");
        }
        arguments = arguments == null ? Map.of() : Map.copyOf(arguments);
    }

    /** 构造一次调用。 */
    public static ToolCall of(String toolName, String target, String sessionId) {
        return new ToolCall(toolName, target, Map.of(), sessionId);
    }
}
