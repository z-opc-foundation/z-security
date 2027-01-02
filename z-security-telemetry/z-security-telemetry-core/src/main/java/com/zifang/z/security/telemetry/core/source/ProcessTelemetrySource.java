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
 * 进程遥测源 —— 当前进程快照。
 *
 * <p>取数命令 {@code ps -eo pid,ppid,user,comm}（Linux/macOS 通用列名）。
 * 每条进程一行一条 PROCESS 事件，属性带 pid / ppid。
 *
 * <p>这是**快照**不是**行为流**：持续行为检测需要常驻采集与事件流，
 * M1 只保证「同一回合内拿到一致的进程事实」，行为流属 M2。
 */
public final class ProcessTelemetrySource implements TelemetrySource {

    private static final String COMMAND = "ps -eo pid,ppid,user,comm 2>/dev/null";

    private final CommandRunner runner;

    public ProcessTelemetrySource(CommandRunner runner) {
        this.runner = runner;
    }

    @Override
    public String name() {
        return "process";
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
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if (first) {
                first = false;
                // ps 的首行是表头（PID PPID USER COMMAND），不是进程。
                if (trimmed.toUpperCase(java.util.Locale.ROOT).startsWith("PID")) {
                    continue;
                }
            }
            // pid ppid user comm —— comm 可能含空格，按前三个空白切，剩余归 comm。
            String[] parts = trimmed.split("\\s+", 4);
            if (parts.length < 4) {
                continue;
            }
            Map<String, String> attributes = new HashMap<>();
            attributes.put("pid", parts[0]);
            attributes.put("ppid", parts[1]);
            events.add(new EndpointEvent(
                    "",
                    device.deviceId(),
                    now,
                    EventCategory.PROCESS,
                    "EXEC",
                    parts[2],
                    parts[3],
                    "SUCCESS",
                    attributes,
                    name()));
        }
        return events;
    }
}
