package com.zifang.z.security.compliance.starter.config;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * 自动装配清单完整性：imports 文件逐行 {@link Class#forName} 必须能加载，且本仓自动装配类恰好登记一次。
 */
class AutoConfigurationImportsIntegrityTest {

    private static final String IMPORTS_RESOURCE =
            "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports";

    @Test
    void everyRegisteredAutoConfigurationLoads() throws IOException, ClassNotFoundException {
        List<String> lines = readLines();
        assertFalse(lines.isEmpty(), "自动装配清单不能为空: " + IMPORTS_RESOURCE);
        for (String line : lines) {
            Class<?> type = Class.forName(line.strip());
            assertNotNull(type, "自动装配类加载失败: " + line);
            assertFalse(type.isInterface(), "自动装配清单里必须是具体类: " + line);
        }
    }

    @Test
    void autoConfigurationIsRegisteredExactlyOnce() throws IOException {
        long occurrences = readLines().stream()
                .filter(line -> line.equals(ComplianceAutoConfiguration.class.getName()))
                .count();
        assertEquals(1, occurrences, "自动装配类必须在清单里恰好登记一次");
    }

    private static List<String> readLines() throws IOException {
        try (InputStream in = AutoConfigurationImportsIntegrityTest.class.getClassLoader()
                .getResourceAsStream(IMPORTS_RESOURCE)) {
            assertNotNull(in, "自动装配清单文件缺失: " + IMPORTS_RESOURCE);
            String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return Arrays.stream(content.split("\\R"))
                    .map(String::trim)
                    .filter(line -> !line.isEmpty() && !line.startsWith("#"))
                    .toList();
        }
    }
}
