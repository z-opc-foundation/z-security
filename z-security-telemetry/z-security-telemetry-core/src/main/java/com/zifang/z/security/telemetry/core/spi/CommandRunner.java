package com.zifang.z.security.telemetry.core.spi;

/**
 * 命令执行 SPI —— 采集器取事实的那一层。
 *
 * <p>抽出来是为了让采集器**可测**：测试喂固定输出，不用真的去 ps/lsof。
 * 约定只执行采集器内写死的只读命令，不接受外部拼接。
 */
public interface CommandRunner {

    /**
     * 执行只读命令。
     *
     * @param command 命令行
     * @return 标准输出；命令不存在/超时/失败返回 {@code null}
     */
    String exec(String command);
}
