package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.EndpointEvent;
import com.zifang.z.security.threatintel.core.domain.Ioc;
import com.zifang.z.security.threatintel.core.domain.IocMatch;
import com.zifang.z.security.threatintel.core.domain.IocType;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MatchEngineTest {

    private static Ioc ioc(String id, IocType type, String value, int confidence) {
        return new Ioc(id, type, value, Ioc.Severity.HIGH, confidence,
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2026-01-02T00:00:00Z"),
                List.of(), "test", List.of());
    }

    private static EndpointEvent event(String id, String subject, String object, Map<String, String> attributes) {
        return new EndpointEvent(id, "dev-1", 1_700_000_000_000L, "NETWORK", "connect", subject, object, attributes);
    }

    @Test
    void ipAndCidrBothHit() {
        InMemoryIocLibrary library = new InMemoryIocLibrary();
        library.add(ioc("ioc-ip", IocType.IP, "203.0.113.7", 90));
        library.add(ioc("ioc-cidr", IocType.IP, "198.51.100.0/24", 80));

        List<IocMatch> matches = new MatchEngine(library).match(List.of(
                event("e1", "dev-1", "203.0.113.7", Map.of()),
                event("e2", "dev-1", "198.51.100.23", Map.of()),
                event("e3", "dev-1", "198.51.101.23", Map.of())));

        assertEquals(2, matches.size());
        assertEquals(1, matches.stream().filter(m -> m.iocId().equals("ioc-ip")).count());
        assertEquals(1, matches.stream().filter(m -> m.iocId().equals("ioc-cidr")).count());
        assertEquals("203.0.113.7", matches.get(0).matchedValue());
    }

    @Test
    void domainMatchesSubdomain() {
        InMemoryIocLibrary library = new InMemoryIocLibrary();
        library.add(ioc("ioc-domain", IocType.DOMAIN, "evil.example.com", 75));

        List<IocMatch> matches = new MatchEngine(library).match(List.of(
                event("e1", "dev-1", "cdn.evil.example.com", Map.of()),
                event("e2", "dev-1", "notevil.example.com", Map.of())));

        assertEquals(1, matches.size());
        assertEquals("e1", matches.get(0).eventId());
    }

    @Test
    void hashIsCaseInsensitive() {
        InMemoryIocLibrary library = new InMemoryIocLibrary();
        library.add(ioc("ioc-hash", IocType.HASH_SHA256,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 95));

        List<IocMatch> matches = new MatchEngine(library)
                .match(List.of(event("e1", "dev-1", "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", Map.of())));

        assertEquals(1, matches.size());
        assertEquals(IocType.HASH_SHA256, matches.get(0).type());
    }

    @Test
    void attributeValuesAreSearchedToo() {
        InMemoryIocLibrary library = new InMemoryIocLibrary();
        library.add(ioc("ioc-email", IocType.EMAIL, "bad@evil.example.com", 60));

        List<IocMatch> matches = new MatchEngine(library)
                .match(List.of(event("e1", "dev-1", "curl", Map.of("remote", "bad@evil.example.com"))));

        assertEquals(1, matches.size());
        assertEquals("bad@evil.example.com", matches.get(0).matchedValue());
    }

    @Test
    void noMatchYieldsEmpty() {
        InMemoryIocLibrary library = new InMemoryIocLibrary();
        library.add(ioc("ioc-ip", IocType.IP, "203.0.113.7", 90));
        List<IocMatch> matches = new MatchEngine(library)
                .match(List.of(event("e1", "dev-1", "8.8.8.8", Map.of())));
        assertTrue(matches.isEmpty());
    }
}
