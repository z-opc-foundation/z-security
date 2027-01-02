package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.CloudSample;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 内置样例装载器 —— 读取 {@code cloud/samples/snapshot.yaml} 与可选的 {@code cloud/samples/usage.yaml}。
 *
 * <p>样例全部虚构（账号 111122223333，域名 example.internal），不连任何云 API。
 */
public final class CloudSampleLoader {

    /** 内置快照。 */
    public static final String BUILTIN_SNAPSHOT = "cloud/samples/snapshot.yaml";
    /** 内置调用记录。 */
    public static final String BUILTIN_USAGE = "cloud/samples/usage.yaml";

    /**
     * 载入内置样例（合并 usage 到快照）。
     *
     * @return 样例
     */
    @SuppressWarnings("unchecked")
    public CloudSample load() {
        Map<String, Object> snapshotMap = readYaml(BUILTIN_SNAPSHOT);
        Map<String, Object> usageMap = readYaml(BUILTIN_USAGE);
        Object usageNode = usageMap.get("usage");
        if (usageNode == null) {
            throw new IllegalStateException("usage.yaml 缺少 usage 字段: " + BUILTIN_USAGE);
        }
        Map<String, Object> merged = new LinkedHashMap<>(snapshotMap);
        merged.put("usage", usageNode);
        CloudSnapshot snapshot = CloudSpecParser.parseSnapshot(merged);
        int usagePrincipals = 0;
        int usageActions = 0;
        if (usageNode instanceof Map<?, ?> um) {
            usagePrincipals = um.size();
        }
        for (List<String> actions : snapshot.usage().values()) {
            usageActions += actions.size();
        }
        return new CloudSample(snapshot, snapshotMap, usageMap, snapshot.resources().size(),
                usagePrincipals, usageActions);
    }

    /** 读取 YAML 顶层 Map。 */
    @SuppressWarnings("unchecked")
    public Map<String, Object> readYaml(String resource) {
        try (InputStream in = CloudSampleLoader.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("内置资源缺失: " + resource);
            }
            return CloudSpecParser.loadYaml(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取内置资源失败: " + resource, e);
        }
    }
}
