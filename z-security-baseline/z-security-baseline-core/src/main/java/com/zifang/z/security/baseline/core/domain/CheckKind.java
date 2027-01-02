package com.zifang.z.security.baseline.core.domain;

/**
 * 检查方式 —— 决定 {@code BaselineEngine} 走哪条探针路径。
 *
 * <ul>
 *   <li>{@code COMMAND} —— 执行只读命令，判定其标准输出</li>
 *   <li>{@code FILE_CONFIG} —— 读配置文件的某个键值（{@code target} 写成 {@code 路径|键}）</li>
 *   <li>{@code FILE_MODE} —— 判文件权限位（八进制，如 {@code 600}）</li>
 *   <li>{@code PATH} —— 判路径存在与否</li>
 *   <li>{@code PROCESS} —— 判进程是否在跑</li>
 *   <li>{@code INVENTORY} —— 清单采集（不判定合规与否，只把现状列出来）</li>
 * </ul>
 */
public enum CheckKind {

    COMMAND,
    FILE_CONFIG,
    FILE_MODE,
    PATH,
    PROCESS,
    INVENTORY
}
