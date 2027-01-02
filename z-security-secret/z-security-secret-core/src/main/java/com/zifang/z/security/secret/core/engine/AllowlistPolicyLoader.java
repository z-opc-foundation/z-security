package com.zifang.z.security.secret.core.engine;

import com.zifang.z.security.secret.core.domain.AllowlistPolicy;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import com.zifang.util.core.lang.MapUtil;

/**
 * 白名单策略装载器 —— 读 {@code secret/allowlist/allowlist.yaml}。
 */
public final class AllowlistPolicyLoader {

    /** 内置资源路径。 */
    public static final String BUILTIN_RESOURCE = "secret/allowlist/allowlist.yaml";

    private AllowlistPolicyLoader() {
    }

    /**
     * 载入内置白名单策略。
     *
     * @return 白名单策略
     */
    public static AllowlistPolicy builtin() {
        try (InputStream in = YamlSupport.openResource(BUILTIN_RESOURCE)) {
            return fromYaml(in);
        } catch (IOException e) {
            throw YamlSupport.wrapIo("读取内置白名单策略失败", e);
        }
    }

    /**
     * 从 YAML 载入。
     *
     * @param in YAML 输入流
     * @return 白名单策略
     */
    @SuppressWarnings("unchecked")
    public static AllowlistPolicy fromYaml(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        if (root == null) {
            return AllowlistPolicy.empty();
        }
        Map<String, Object> section = root.get("allowlist") instanceof Map
                ? (Map<String, Object>) root.get("allowlist") : root;
        List<String> paths = MapUtil.parseStringList(section, "paths", "allowlist.paths");
        Set<String> fingerprints = new LinkedHashSet<>(MapUtil.parseStringList(section, "fingerprints", "allowlist.fingerprints"));
        List<String> placeholders = MapUtil.parseStringList(section, "placeholders", "allowlist.placeholders");
        return new AllowlistPolicy(paths, fingerprints, placeholders);
    }

}
