package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.Ioc;
import com.zifang.z.security.threatintel.core.domain.IocType;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IocImporterImportJsonTest {

    @Test
    void validEntriesAreAcceptedAndBadOnesCarryReason() {
        String json = """
                [
                  {"id":"ioc-1","type":"ip","value":"203.0.113.7","confidence":90,"severity":"high"},
                  {"id":"ioc-2","type":"domain","value":"evil.example.com","confidence":70},
                  {"id":"ioc-3","type":"ip","value":"999.1.1.1"},
                  {"id":"ioc-4","type":"unknown","value":"x"}
                ]
                """;
        IocImporter.ImportResult result =
                new IocImporter().importJson(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)));

        assertEquals(2, result.accepted().size());
        assertEquals(2, result.rejected().size());
        assertTrue(result.rejected().get(0).contains("第 3 条"));
        assertTrue(result.rejected().get(0).contains("非法 IPv4"));
        assertTrue(result.rejected().get(1).contains("第 4 条"));
        assertTrue(result.rejected().get(1).contains("未知指标类型"));
    }

    @Test
    void nonArrayRootIsRejected() {
        IocImporter.ImportResult result = new IocImporter()
                .importJson(new ByteArrayInputStream("{\"id\":\"x\"}".getBytes(StandardCharsets.UTF_8)));
        assertTrue(result.accepted().isEmpty());
        assertEquals(1, result.rejected().size());
        assertTrue(result.rejected().get(0).contains("顶层必须是数组"));
    }

    @Test
    void defaultsAreAppliedWhenFieldsAbsent() {
        String json = "[{\"id\":\"ioc-1\",\"type\":\"ip\",\"value\":\"203.0.113.7\"}]";
        IocImporter.ImportResult result =
                new IocImporter().importJson(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)));
        Ioc ioc = result.accepted().get(0);
        assertEquals(50, ioc.confidence());
        assertEquals(Ioc.Severity.MEDIUM, ioc.severity());
        assertEquals("unknown", ioc.source());
        assertEquals(IocType.IP, ioc.type());
    }
}
