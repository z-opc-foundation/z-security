package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.LicensePolicy;
import com.zifang.z.security.supplychain.core.domain.LicenseVerdict;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import com.zifang.util.core.lang.MapUtil;

/**
 * 许可证策略装载 —— 哪些许可证能进、哪些不能进。
 */
public final class LicensePolicyLoader {

    /** 内置资源路径。 */
    public static final String BUILTIN_RESOURCE = "supplychain/policies/license-policy.yaml";

    private LicensePolicyLoader() {
    }

    /**
     * 载入内置策略。
     *
     * @return 许可证策略
     */
    public static LicensePolicy builtin() {
        try (InputStream in = LicensePolicyLoader.class.getClassLoader().getResourceAsStream(BUILTIN_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("内置许可证策略缺失: " + BUILTIN_RESOURCE);
            }
            return fromYaml(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取内置许可证策略失败", e);
        }
    }

    /**
     * 从 YAML 载入。
     *
     * @param in YAML 输入流
     * @return 许可证策略
     */
    @SuppressWarnings("unchecked")
    public static LicensePolicy fromYaml(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        if (root == null) {
            return new LicensePolicy(List.of(), List.of(), LicenseVerdict.REVIEW_REQUIRED);
        }
        Map<String, Object> section = root.get("licensePolicy") instanceof Map
                ? (Map<String, Object>) root.get("licensePolicy") : root;
        LicenseVerdict unknown = LicenseVerdict.REVIEW_REQUIRED;
        Object rawUnknown = section.get("unknownVerdict");
        if (rawUnknown != null) {
            try {
                unknown = LicenseVerdict.valueOf(String.valueOf(rawUnknown).trim().toUpperCase());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("unknownVerdict 不是合法取值: " + rawUnknown);
            }
        }
        return new LicensePolicy(MapUtil.parseStringList(section, "allowed"), MapUtil.parseStringList(section, "denied"), unknown);
    }

}
