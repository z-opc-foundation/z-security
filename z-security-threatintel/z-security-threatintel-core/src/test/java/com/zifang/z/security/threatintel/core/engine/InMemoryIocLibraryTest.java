package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.Ioc;
import com.zifang.z.security.threatintel.core.domain.IocType;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InMemoryIocLibraryTest {

    private static Ioc ioc(String id, IocType type, String value, int confidence) {
        return new Ioc(id, type, value, Ioc.Severity.MEDIUM, confidence,
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2026-01-02T00:00:00Z"),
                List.of(), "test", List.of());
    }

    @Test
    void sameTypeAndValueKeepsHigherConfidence() {
        InMemoryIocLibrary library = new InMemoryIocLibrary();
        library.add(ioc("low", IocType.IP, "203.0.113.7", 30));
        library.add(ioc("high", IocType.IP, "203.0.113.7", 90));
        library.add(ioc("mid", IocType.IP, "203.0.113.7", 60));

        assertEquals(1, library.size());
        assertEquals("high", library.find(IocType.IP, "203.0.113.7").orElseThrow().id());
    }

    @Test
    void lookupIsCaseInsensitive() {
        InMemoryIocLibrary library = new InMemoryIocLibrary();
        library.add(ioc("domain", IocType.DOMAIN, "Evil.Example.com", 70));
        assertTrue(library.find(IocType.DOMAIN, "evil.example.com").isPresent());
        assertTrue(library.find(IocType.IP, "evil.example.com").isEmpty());
    }

    @Test
    void nullInputIsIgnored() {
        InMemoryIocLibrary library = new InMemoryIocLibrary();
        library.add(null);
        assertEquals(0, library.size());
    }
}
