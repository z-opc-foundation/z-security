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
 * 登录遥测源 —— 当前登录会话。
 *
 * <p>取数命令 {@code who}。每行一个会话一条 LOGIN 事件，属性带 tty / time / host。
 */
public final class LoginTelemetrySource implements TelemetrySource {

    private static final String COMMAND = "who 2>/dev/null";

    private final CommandRunner runner;

    public LoginTelemetrySource(CommandRunner runner) {
        this.runner = runner;
    }

    @Override
    public String name() {
        return "login";
    }

    @Override
    public List<EndpointEvent> collect(DeviceContext device) {
        String output = runner.exec(COMMAND);
        if (output == null) {
            return List.of();
        }
        Instant now = Instant.now();
        List<EndpointEvent> events = new ArrayList<>();
        for (String line : output.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] parts = trimmed.split("\\s+");
            if (parts.length < 2) {
                continue;
            }
            Map<String, String> attributes = new HashMap<>();
            attributes.put("tty", parts[1]);
            if (parts.length > 2) {
                attributes.put("time", parts[2]);
            }
            if (parts.length > 3) {
                attributes.put("host", parts[3]);
            }
            events.add(new EndpointEvent(
                    "",
                    device.deviceId(),
                    now,
                    EventCategory.LOGIN,
                    "LOGIN",
                    parts[0],
                    parts[1],
                    "SUCCESS",
                    attributes,
                    name()));
        }
        return events;
    }
}
