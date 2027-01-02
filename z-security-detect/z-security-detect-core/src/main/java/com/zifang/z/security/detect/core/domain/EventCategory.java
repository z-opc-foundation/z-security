package com.zifang.z.security.detect.core.domain;

/**
 * 终端事件类别（检测侧的数据源维度）。
 *
 * <p>与 z-security-telemetry 的 {@code EventCategory} **同名同序但独立定义**：
 * 两个仓各自独立发布、不互相依赖，事件类别是事实契约不是代码契约。
 */
public enum EventCategory {

    PROCESS,
    FILE,
    NETWORK,
    LOGIN,
    AUTH,
    SERVICE,
    CONFIG,
    SYSTEM
}
