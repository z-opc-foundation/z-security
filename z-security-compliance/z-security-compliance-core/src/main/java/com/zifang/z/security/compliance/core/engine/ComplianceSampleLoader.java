package com.zifang.z.security.compliance.core.engine;

import com.zifang.z.security.compliance.core.domain.ComplianceSample;
import com.zifang.z.security.compliance.core.domain.ControlItem;
import com.zifang.z.security.compliance.core.domain.FindingEvidence;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.List;

/**
 * 内置样例装载器 —— 控制项库（{@code compliance/samples/controls.yaml}）与证据样例
 * （{@code compliance/samples/findings.yaml}）。
 *
 * <p>⚠️ 内置库与样例是<b>样例</b>不是全集：真实控制项与跨仓证据由宿主通过
 * {@code ComplianceSpecParser} 注入。
 */
public final class ComplianceSampleLoader {

    /** 内置控制项库（等保 2.0 + ISO 27001）。 */
    public static final String BUILTIN_CONTROLS = "compliance/samples/controls.yaml";
    /** 内置证据样例（多仓来源）。 */
    public static final String BUILTIN_FINDINGS = "compliance/samples/findings.yaml";

    private ComplianceSampleLoader() {
    }

    /** 内置控制项库（两框架全量）。 */
    public static List<ControlItem> builtinControls() {
        try (InputStream in = open(BUILTIN_CONTROLS)) {
            return ComplianceSpecParser.controlsFromYaml(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取内置控制项库失败: " + BUILTIN_CONTROLS, e);
        }
    }

    /** 内置证据样例（多仓来源）。 */
    public static List<FindingEvidence> builtinFindings() {
        try (InputStream in = open(BUILTIN_FINDINGS)) {
            return ComplianceSpecParser.findingsFromYaml(in);
        } catch (IOException e) {
            throw new UncheckedIOException("读取内置证据样例失败: " + BUILTIN_FINDINGS, e);
        }
    }

    /** 内置样例快照（控制项库 + 证据样例）。 */
    public static ComplianceSample builtinSample() {
        return new ComplianceSample(builtinControls(), builtinFindings());
    }

    private static InputStream open(String resource) {
        InputStream in = ComplianceSampleLoader.class.getClassLoader().getResourceAsStream(resource);
        if (in == null) {
            throw new IllegalStateException("内置资源缺失: " + resource);
        }
        return in;
    }
}
