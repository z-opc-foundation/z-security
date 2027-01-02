package com.zifang.z.security.forensics.core.spi;

/**
 * 命令执行 SPI —— 取证侧的只读取数。
 *
 * <p>与采集仓（z-security-telemetry）同名同义但独立定义：取证仓要能**独立取证**
 * （证据链要求采集工具可替换、可审计），不与日常采集通道耦合。
 */
public interface CommandRunner {

    /**
     * 执行只读命令。
     *
     * @param command 命令行
     * @return 标准输出；取不到返回 {@code null}
     */
    String exec(String command);
}
