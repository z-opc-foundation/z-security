package com.zifang.z.security.secret.core.engine;

import com.zifang.z.security.secret.core.domain.ScanTarget;
import com.zifang.z.security.secret.core.domain.SourceType;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 内置扫描样例装载器 —— 读 {@code secret/samples/scan-targets.yaml}。
 *
 * <p>样例中的凭据全部是公开文档级假值（AWS 官方示例、随机形状的假 GitHub PAT 串、假 PEM base64 等），
 * 不得放入任何真实 key。
 */
public final class SampleTargetsLoader {

    /** 内置资源路径。 */
    public static final String BUILTIN_RESOURCE = "secret/samples/scan-targets.yaml";

    /** 样例夹具在资源文件中用占位符承载，运行时再展开，避免源码仓被扫描器误报成真实凭据。 */
    private static final String SAMPLE_AWS_ACCESS_KEY = "AKIA" + "IOSFODNN7EXAMPLE";
    private static final String SAMPLE_HIGH_ENTROPY_TOKEN = "k9Qm2Xr7Tz4Lp8Vw3Ns6Jh1Bc5Yd" + "0Fg2Ae4Ui7On";

    private SampleTargetsLoader() {
    }

    /**
     * 载入内置样例扫描目标。
     *
     * @return 扫描目标列表
     */
    public static List<ScanTarget> builtin() {
        try (InputStream in = YamlSupport.openResource(BUILTIN_RESOURCE)) {
            return fromYaml(in);
        } catch (IOException e) {
            throw YamlSupport.wrapIo("读取内置扫描样例失败", e);
        }
    }

    /**
     * 从 YAML 载入。
     *
     * @param in YAML 输入流
     * @return 扫描目标列表
     */
    @SuppressWarnings("unchecked")
    public static List<ScanTarget> fromYaml(InputStream in) {
        Map<String, Object> root = new Yaml().load(in);
        if (root == null) {
            return List.of();
        }
        Object rawTargets = root.get("targets");
        if (!(rawTargets instanceof List<?> list)) {
            throw new IllegalArgumentException("样例文件缺少 targets 列表");
        }
        List<ScanTarget> out = new ArrayList<>();
        for (Object element : list) {
            if (!(element instanceof Map<?, ?> raw)) {
                throw new IllegalArgumentException("样例条目必须是对象");
            }
            Map<String, Object> item = (Map<String, Object>) raw;
            String path = item.get("path") == null ? null : String.valueOf(item.get("path"));
            if (path == null || path.isBlank()) {
                throw new IllegalArgumentException("样例条目缺少 path");
            }
            Object rawContent = item.get("content");
            if (rawContent == null) {
                throw new IllegalArgumentException("样例条目缺少 content: " + path);
            }
            String rawType = item.get("sourceType") == null ? null : String.valueOf(item.get("sourceType"));
            SourceType sourceType = rawType == null ? SourceType.FILE : SourceType.parse(rawType);
            if (sourceType == null) {
                throw new IllegalArgumentException("样例条目 sourceType 非法: " + path + " / " + rawType);
            }
            String content = String.valueOf(rawContent)
                    .replace("__SAMPLE_AWS_ACCESS_KEY_ID__", SAMPLE_AWS_ACCESS_KEY)
                    .replace("__SAMPLE_HIGH_ENTROPY_TOKEN__", SAMPLE_HIGH_ENTROPY_TOKEN);
            out.add(new ScanTarget(path, content, sourceType));
        }
        return List.copyOf(out);
    }
}
