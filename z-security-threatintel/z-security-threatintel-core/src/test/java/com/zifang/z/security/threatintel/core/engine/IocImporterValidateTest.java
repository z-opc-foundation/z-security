package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.IocType;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class IocImporterValidateTest {

    @Test
    void validValuesAreAccepted() {
        assertDoesNotThrow(() -> IocImporter.validate(IocType.IP, "203.0.113.7"));
        assertDoesNotThrow(() -> IocImporter.validate(IocType.IP, "203.0.113.0/24"));
        assertDoesNotThrow(() -> IocImporter.validate(IocType.DOMAIN, "evil.example.com"));
        assertDoesNotThrow(() -> IocImporter.validate(IocType.HASH_SHA256,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        assertDoesNotThrow(() -> IocImporter.validate(IocType.CVE, "CVE-2024-1234"));
        assertDoesNotThrow(() -> IocImporter.validate(IocType.EMAIL, "bad@evil.example.com"));
        assertDoesNotThrow(() -> IocImporter.validate(IocType.URL, "https://evil.example.com/x"));
    }

    @Test
    void malformedValuesAreRejectedWithReason() {
        assertThrows(IllegalArgumentException.class, () -> IocImporter.validate(IocType.IP, "999.1.1.1"));
        assertThrows(IllegalArgumentException.class, () -> IocImporter.validate(IocType.IP, "203.0.113"));
        assertThrows(IllegalArgumentException.class, () -> IocImporter.validate(IocType.IP, "203.0.113.0/33"));
        assertThrows(IllegalArgumentException.class, () -> IocImporter.validate(IocType.IP, "203.0.113.0/x"));
        assertThrows(IllegalArgumentException.class, () -> IocImporter.validate(IocType.DOMAIN, "not_a_domain"));
        assertThrows(IllegalArgumentException.class, () -> IocImporter.validate(IocType.HASH_SHA256, "abc"));
        assertThrows(IllegalArgumentException.class, () -> IocImporter.validate(IocType.CVE, "2024-1234"));
        assertThrows(IllegalArgumentException.class, () -> IocImporter.validate(IocType.EMAIL, "no-at-sign"));
        assertThrows(IllegalArgumentException.class, () -> IocImporter.validate(IocType.URL, "ftp://evil.example.com"));
    }
}
