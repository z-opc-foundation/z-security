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
 * 服务遥测源 —— 正在运行的服务单元。
 *
 * <p>Linux 走 {@code systemctl list-units}，macOS 走 {@code launchctl list}；
 * 两条命令都试，谁先出数据用谁。两个都没有则返回空列表（不抛）。
 *
 * <p>服务面是终端加固与检测的交叉点：基线仓判「该不该开着」，本仓报「现在开着什么」。
 */
public final class ServiceTelemetrySource implements TelemetrySource {

    private static final String SYSTEMD = "systemctl list-units --type=service --state=running --no-legend 2>/dev/null";
    private static final String LAUNCHD = "launchctl list 2>/dev/null";

    private final CommandRunner runner;

    public ServiceTelemetrySource(CommandRunner runner) {
        this.runner = runner;
    }

    @Override
    public String name() {
        return "service";
    }

    @Override
    public List<EndpointEvent> collect(DeviceContext device) {
        List<EndpointEvent> events = parseSystemd(runner.exec(SYSTEMD), device);
        if (!events.isEmpty()) {
            return events;
        }
        return parseLaunchd(runner.exec(LAUNCHD), device);
    }

    private List<EndpointEvent> parseSystemd(String output, DeviceContext device) {
        if (output == null || output.isBlank()) {
            return List.of();
        }
        Instant now = Instant.now();
        List<EndpointEvent> events = new ArrayList<>();
        for (String line : output.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("UNIT")) {
                continue;
            }
            String[] parts = trimmed.split("\\s+");
            if (parts.length < 4) {
                continue;
            }
            Map<String, String> attributes = new HashMap<>();
            attributes.put("unit", parts[0]);
            attributes.put("state", parts[2]);
            attributes.put("subState", parts[3]);
            events.add(new EndpointEvent(
                    "", device.deviceId(), now, EventCategory.SERVICE, "RUNNING", parts[0], parts[0],
                    "SUCCESS", attributes, name()));
        }
        return events;
    }

    private List<EndpointEvent> parseLaunchd(String output, DeviceContext device) {
        if (output == null || output.isBlank()) {
            return List.of();
        }
        Instant now = Instant.now();
        List<EndpointEvent> events = new ArrayList<>();
        boolean first = true;
        for (String line : output.split("\\R")) {
            if (first) {
                first = false;
                if (line.toUpperCase(java.util.Locale.ROOT).startsWith("PID")) {
                    continue;
                }
            }
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] parts = trimmed.split("\\s+");
            if (parts.length < 3) {
                continue;
            }
            String label = parts[2];
            Map<String, String> attributes = new HashMap<>();
            attributes.put("unit", label);
            attributes.put("pid", parts[0]);
            events.add(new EndpointEvent(
                    "", device.deviceId(), now, EventCategory.SERVICE, "RUNNING", label, label,
                    "SUCCESS", attributes, name()));
        }
        return events;
    }
}
