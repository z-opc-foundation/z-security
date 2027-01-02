package com.zifang.z.security.baseline.starter.config;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 自动装配清单完整性 —— 防止「装配类写了但 imports 文件漏登记」这类静默失效。
 *
 * <p>这类事故在组织内真实发生过：imports 文件里两份类名清单并存，装配行为与预期不一致。
 * 因此这里同时卡「必须登记」与「不能重复登记」。
 */
class AutoConfigurationImportsIntegrityTest {

    private static final String IMPORTS_RESOURCE =
            "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports";

    @Test
    void autoConfigurationIsRegisteredExactlyOnce() throws IOException {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream(IMPORTS_RESOURCE)) {
            assertNotNull(in, "自动装配清单文件缺失: " + IMPORTS_RESOURCE);
            String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            String[] lines = content.split("\\R");
            long occurrences = Arrays.stream(lines)
                    .map(String::trim)
                    .filter(line -> line.equals(BaselineAutoConfiguration.class.getName()))
                    .count();

            assertEquals(1, occurrences, "自动装配类必须在清单里恰好登记一次");
            assertTrue(content.contains(BaselineAutoConfiguration.class.getName()));
        }
    }
}
