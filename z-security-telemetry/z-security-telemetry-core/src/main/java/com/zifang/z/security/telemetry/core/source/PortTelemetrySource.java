package com.zifang.z.security.telemetry.core.source;

import com.zifang.z.security.telemetry.core.domain.DeviceContext;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.EventCategory;
import com.zifang.z.security.telemetry.core.spi.CommandRunner;
import com.zifang.z.security.telemetry.core.spi.TelemetrySource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 网络遥测源 —— 正在监听的 TCP 端口与对端地址。
 *
 * <p>取数命令 {@code lsof -nP -iTCP -sTCP:LISTEN}。每条监听一条 NETWORK 事件，
 * 动作 LISTEN，客体为 {@code 地址:端口}，属性拆出 address / port / process。
 *
 * <p>「谁在听什么端口」是终端侧最基础的事实面：暴露面、异常端口、横向移动的落点都在这里。
 */
public final class PortTelemetrySource implements TelemetrySource {

    private static final String COMMAND = "lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null";

    private final CommandRunner runner;

    public PortTelemetrySource(CommandRunner runner) {
        this.runner = runner;
    }

    @Override
    public String name() {
        return "port";
    }

    @Override
    public List<EndpointEvent> collect(DeviceContext device) {
        String output = runner.exec(COMMAND);
        if (output == null) {
            return List.of();
        }
        Instant now = Instant.now();
        List<EndpointEvent> events = new ArrayList<>();
        boolean first = true;
        for (String line : output.split("\\R")) {
            if (first) {
                // lsof 首行是表头（COMMAND PID USER ...），跳过。
                first = false;
                if (line.toUpperCase(java.util.Locale.ROOT).startsWith("COMMAND")) {
                    continue;
                }
            }
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] parts = trimmed.split("\\s+");
            if (parts.length < 9) {
                continue;
            }
            String process = parts[0];
            // 地址字段不是最后一列——最后一列通常是 "(LISTEN)"。从后往前找形如 host:port 的字段。
            String addressAndPort = null;
            for (int i = parts.length - 1; i >= 1; i--) {
                String candidate = parts[i];
                int colon = candidate.lastIndexOf(':');
                if (colon <= 0 || colon == candidate.length() - 1) {
                    continue;
                }
                String port = candidate.substring(colon + 1);
                if (!port.chars().allMatch(Character::isDigit)) {
                    continue;
                }
                addressAndPort = candidate;
                break;
            }
            if (addressAndPort == null) {
                continue;
            }
            String address = addressAndPort.substring(0, addressAndPort.lastIndexOf(':'));
            String port = addressAndPort.substring(addressAndPort.lastIndexOf(':') + 1);

            Map<String, String> attributes = new HashMap<>();
            attributes.put("address", address);
            attributes.put("port", port);
            attributes.put("process", process);
            events.add(new EndpointEvent(
                    "",
                    device.deviceId(),
                    now,
                    EventCategory.NETWORK,
                    "LISTEN",
                    process,
                    addressAndPort,
                    "SUCCESS",
                    attributes,
                    name()));
        }
        return events;
    }
}
