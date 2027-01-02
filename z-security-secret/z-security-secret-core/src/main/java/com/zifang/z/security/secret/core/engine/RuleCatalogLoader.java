package com.zifang.z.security.secret.core.engine;

import com.zifang.z.security.secret.core.domain.SecretRule;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;

/**
 * 规则库装载器 —— 读 {@code secret/rules/secret-rules.yaml}。
 *
 * <p>与 supplychain 的 YAML 装载器同款写法：内置资源用 {@link #builtin()}，
 * 自定义规则用 {@link #fromYaml(InputStream)}。
 */
public final class RuleCatalogLoader {

    /** 内置资源路径。 */
    public static final String BUILTIN_RESOURCE = "secret/rules/secret-rules.yaml";

    private RuleCatalogLoader() {
    }

    /**
     * 载入内置规则库。
     *
     * @return 规则列表
     */
    public static List<SecretRule> builtin() {
        try (InputStream in = YamlSupport.openResource(BUILTIN_RESOURCE)) {
            return fromYaml(in);
        } catch (IOException e) {
            throw YamlSupport.wrapIo("读取内置规则库失败", e);
        }
    }

    /**
     * 从 YAML 载入规则。
     *
     * @param in YAML 输入流
     * @return 规则列表
     */
    public static List<SecretRule> fromYaml(InputStream in) {
        return YamlSupport.loadRules(in);
    }
}
