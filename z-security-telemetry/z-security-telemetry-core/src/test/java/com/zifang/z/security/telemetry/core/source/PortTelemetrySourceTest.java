package com.zifang.z.security.telemetry.core.source;

import com.zifang.z.security.telemetry.core.domain.DeviceContext;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.EventCategory;
import com.zifang.z.security.telemetry.core.spi.FakeCommandRunner;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PortTelemetrySourceTest {

    private static final String COMMAND = "lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null";

    @Test
    void listeningPortsAreParsedIntoNetworkEvents() {
        FakeCommandRunner runner = new FakeCommandRunner().command(COMMAND, """
                COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
                nginx     641 root    6u  IPv4  0x11      0t0  TCP *:8080 (LISTEN)
                java     1024 zifang  7u  IPv6  0x12      0t0  TCP [::1]:9090 (LISTEN)
                """);
        PortTelemetrySource source = new PortTelemetrySource(runner);

        List<EndpointEvent> events = source.collect(new DeviceContext("dev-1", "host-1", "linux"));

        assertEquals(2, events.size());
        EndpointEvent first = events.get(0);
        assertEquals(EventCategory.NETWORK, first.category());
        assertEquals("LISTEN", first.action());
        assertEquals("nginx", first.subject());
        assertEquals("*:8080", first.object());
        assertEquals("8080", first.attributes().get("port"));
        assertEquals("*", first.attributes().get("address"));
        assertEquals("java", events.get(1).subject());
        assertEquals("9090", events.get(1).attributes().get("port"));
    }

    @Test
    void noListenerYieldsNoEvents() {
        PortTelemetrySource source = new PortTelemetrySource(new FakeCommandRunner().command(COMMAND, ""));

        assertTrue(source.collect(new DeviceContext("dev-1", "host-1", "linux")).isEmpty());
    }
}
