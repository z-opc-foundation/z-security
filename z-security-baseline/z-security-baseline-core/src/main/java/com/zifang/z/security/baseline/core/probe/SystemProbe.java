package com.zifang.z.security.baseline.core.probe;

import com.zifang.z.security.baseline.core.domain.OsFamily;

import java.util.Set;

/**
 * 探针 SPI —— 取事实的那一层。
 *
 * <p>存在的意义：规则判定与「怎么从这台机器上取事实」解耦，于是同一套规则既能跑真机（本机实现），
 * 也能在测试里喂假事实（测试替身），不需要任何特权、也不碰真实系统状态。
 *
 * <p>约定：所有方法**只读**——探针不做任何变更，处置动作归 z-security-response，不在本仓。
 */
public interface SystemProbe {

    /** 当前运行 OS 族。 */
    OsFamily currentOs();

    /**
     * 执行只读命令并返回标准输出。
     *
     * @param command 命令行（来自本仓规则库，不接受外部输入）
     * @return 标准输出；命令不存在/超时/失败返回 {@code null}
     */
    String exec(String command);

    /** 路径是否存在。 */
    boolean pathExists(String path);

    /**
     * 读文件内容。
     *
     * @param path 文件路径
     * @return 文件内容；不存在或读不到返回 {@code null}
     */
    String readFile(String path);

    /**
     * 文件权限位。
     *
     * @param path 文件路径
     * @return 八进制权限串（如 {@code 600}）；不存在返回 {@code null}
     */
    String fileMode(String path);

    /**
     * 进程是否在运行。
     *
     * @param name 进程名
     * @return 在跑返回 true、不在跑返回 false；**判不了返回 null**（不能把「查不到」当成「没在跑」）
     */
    Boolean processRunning(String name);

    /**
     * 正在监听的 TCP 端口（字符串形式，便于与规则里的期望值直接比）。
     *
     * @return 端口集合；**查不到返回 null**（空集合 = 确实没有监听，两者语义不同）
     */
    Set<String> listeningPorts();
}
