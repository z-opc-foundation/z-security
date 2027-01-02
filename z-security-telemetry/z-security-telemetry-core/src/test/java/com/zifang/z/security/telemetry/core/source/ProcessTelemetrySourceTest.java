package com.zifang.z.security.telemetry.core.source;

import com.zifang.z.security.telemetry.core.domain.DeviceContext;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.EventCategory;
import com.zifang.z.security.telemetry.core.spi.FakeCommandRunner;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProcessTelemetrySourceTest {

    private static final String COMMAND = "ps -eo pid,ppid,user,comm 2>/dev/null";

    @Test
    void processesAreParsedIntoEvents() {
        FakeCommandRunner runner = new FakeCommandRunner().command(COMMAND, """
                PID  PPID USER     COMMAND
                  1     0 root     /sbin/launchd
                321     1 zifang   /Applications/Code Helper
                """);
        ProcessTelemetrySource source = new ProcessTelemetrySource(runner);

        List<EndpointEvent> events = source.collect(new DeviceContext("dev-1", "host-1", "macos"));

        assertEquals(2, events.size());
        EndpointEvent first = events.get(0);
        assertEquals(EventCategory.PROCESS, first.category());
        assertEquals("EXEC", first.action());
        assertEquals("root", first.subject());
        assertEquals("/sbin/launchd", first.object());
        assertEquals("1", first.attributes().get("pid"));
        assertEquals("0", first.attributes().get("ppid"));
        assertEquals("dev-1", first.deviceId());
        assertEquals("process", first.source());
    }

    @Test
    void missingCommandYieldsNoEvents() {
        ProcessTelemetrySource source = new ProcessTelemetrySource(new FakeCommandRunner());

        assertTrue(source.collect(new DeviceContext("dev-1", "host-1", "macos")).isEmpty());
    }

    @Test
    void headerAndShortLinesAreSkipped() {
        FakeCommandRunner runner = new FakeCommandRunner().command(COMMAND, """
                PID  PPID USER     COMMAND
                123
                """);
        ProcessTelemetrySource source = new ProcessTelemetrySource(runner);

        List<EndpointEvent> events = source.collect(new DeviceContext("dev-1", "host-1", "linux"));

        assertTrue(events.isEmpty(), "表头与字段不足的行都不该变成事件");
    }
}
