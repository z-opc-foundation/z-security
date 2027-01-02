package com.zifang.z.security.telemetry.core.spi;

import java.util.HashMap;
import java.util.Map;

/** 测试替身命令执行器 —— 喂固定输出，不真的去 ps/lsof。 */
public final class FakeCommandRunner implements CommandRunner {

    private final Map<String, String> outputs = new HashMap<>();

    public FakeCommandRunner command(String command, String output) {
        outputs.put(command, output);
        return this;
    }

    @Override
    public String exec(String command) {
        return outputs.get(command);
    }
}
