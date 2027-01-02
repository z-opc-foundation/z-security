package com.zifang.z.security.baseline.core.probe;

import com.zifang.z.security.baseline.core.domain.OsFamily;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * 测试替身探针 —— 用假事实喂规则，不碰真实系统。
 *
 * <p>这样规则判定的每一支（取到 / 取不到 / 不符合 / 清单）都能被确定性地测到，
 * 测试不依赖本机环境、也不需要任何特权。
 */
public final class FakeSystemProbe implements SystemProbe {

    private final Map<String, String> commandOutputs = new HashMap<>();
    private final Map<String, String> fileContents = new HashMap<>();
    private final Map<String, String> fileModes = new HashMap<>();
    private final Set<String> existingPaths = new HashSet<>();
    private final Map<String, Boolean> processes = new HashMap<>();
    private final Set<String> ports = new HashSet<>();
    private OsFamily os = OsFamily.LINUX;

    public FakeSystemProbe os(OsFamily value) {
        this.os = value;
        return this;
    }

    public FakeSystemProbe command(String command, String output) {
        commandOutputs.put(command, output);
        return this;
    }

    public FakeSystemProbe file(String path, String content) {
        fileContents.put(path, content);
        return this;
    }

    public FakeSystemProbe mode(String path, String mode) {
        fileModes.put(path, mode);
        return this;
    }

    public FakeSystemProbe path(String path) {
        existingPaths.add(path);
        return this;
    }

    public FakeSystemProbe process(String name, boolean running) {
        processes.put(name, running);
        return this;
    }

    public FakeSystemProbe ports(String... values) {
        ports.addAll(Set.of(values));
        return this;
    }

    @Override
    public OsFamily currentOs() {
        return os;
    }

    @Override
    public String exec(String command) {
        return commandOutputs.get(command);
    }

    @Override
    public boolean pathExists(String path) {
        return existingPaths.contains(path);
    }

    @Override
    public String readFile(String path) {
        return fileContents.get(path);
    }

    @Override
    public String fileMode(String path) {
        return fileModes.get(path);
    }

    @Override
    public Boolean processRunning(String name) {
        return processes.get(name);
    }

    @Override
    public Set<String> listeningPorts() {
        return new HashSet<>(ports);
    }
}
