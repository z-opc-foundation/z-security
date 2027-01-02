package com.zifang.z.security.secret.starter.config;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class AutoConfigurationImportsIntegrityTest {

    private static final String IMPORTS_RESOURCE =
            "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports";

    @Test
    void autoConfigurationIsRegisteredExactlyOnce() throws IOException {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream(IMPORTS_RESOURCE)) {
            assertNotNull(in, "自动装配清单文件缺失: " + IMPORTS_RESOURCE);
            String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            long occurrences = Arrays.stream(content.split("\\R"))
                    .map(String::trim)
                    .filter(line -> line.equals(SecretAutoConfiguration.class.getName()))
                    .count();
            assertEquals(1, occurrences, "自动装配类必须在清单里恰好登记一次");
        }
    }

    @Test
    void everyRegisteredClassIsLoadable() throws IOException {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream(IMPORTS_RESOURCE)) {
            assertNotNull(in);
            String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            for (String line : content.split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                try {
                    Class.forName(trimmed);
                } catch (ClassNotFoundException e) {
                    throw new AssertionError("自动装配清单里的类不可加载: " + trimmed, e);
                }
            }
        }
    }
}
