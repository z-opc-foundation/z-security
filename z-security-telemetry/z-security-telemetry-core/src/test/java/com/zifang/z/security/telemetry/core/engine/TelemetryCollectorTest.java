package com.zifang.z.security.telemetry.core.engine;

import com.zifang.z.security.telemetry.core.domain.DeviceContext;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.EventCategory;
import com.zifang.z.security.telemetry.core.domain.TelemetryBatch;
import com.zifang.z.security.telemetry.core.report.NdjsonExporter;
import com.zifang.z.security.telemetry.core.spi.FakeCommandRunner;
import com.zifang.z.security.telemetry.core.spi.TelemetrySource;
import com.zifang.z.security.telemetry.core.source.ProcessTelemetrySource;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TelemetryCollectorTest {

    private static final String PS = "ps -eo pid,ppid,user,comm 2>/dev/null";

    @Test
    void oneFailingSourceDoesNotBreakTheBatch() {
        TelemetrySource broken = new TelemetrySource() {
            @Override
            public String name() {
                return "broken";
            }

            @Override
            public List<EndpointEvent> collect(DeviceContext device) {
                throw new IllegalStateException("采集炸了");
            }
        };
        TelemetrySource healthy = new ProcessTelemetrySource(new FakeCommandRunner().command(PS,
                "  1     0 root     /sbin/launchd"));

        TelemetryCollector collector = new TelemetryCollector(List.of(broken, healthy));

        TelemetryBatch batch = collector.collect(new DeviceContext("dev-1", "host-1", "linux"));

        assertEquals(1, batch.size());
        assertEquals("dev-1", batch.deviceId());
    }

    @Test
    void batchEventsCarryIdsAndDevice() {
        TelemetrySource healthy = new ProcessTelemetrySource(new FakeCommandRunner().command(PS,
                "  1     0 root     /sbin/launchd"));

        TelemetryBatch batch = new TelemetryCollector(List.of(healthy)).collect(new DeviceContext("dev-9", "host-9", "linux"));

        EndpointEvent event = batch.events().get(0);
        assertEquals("dev-9", event.deviceId());
        assertEquals(EventCategory.PROCESS, event.category());
        assertTrue(event.eventId().length() == 32);
    }

    @Test
    void ndjsonExportIsOneLinePerEvent() {
        TelemetrySource healthy = new ProcessTelemetrySource(new FakeCommandRunner().command(PS,
                "  1     0 root     /sbin/launchd\n  2     1 root     /sbin/launchd"));
        TelemetryBatch batch = new TelemetryCollector(List.of(healthy)).collect(new DeviceContext("dev-1", "host-1", "linux"));

        String ndjson = new NdjsonExporter().export(batch);

        assertEquals(2, ndjson.lines().filter(line -> !line.isBlank()).count());
        assertTrue(ndjson.contains("\"category\":\"PROCESS\""));
        assertTrue(ndjson.contains("\"deviceId\":\"dev-1\""));
    }
}
