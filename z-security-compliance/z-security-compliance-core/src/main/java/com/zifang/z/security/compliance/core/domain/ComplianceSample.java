package com.zifang.z.security.compliance.core.domain;

import java.util.List;

/**
 * 内置样例快照 —— 控制项库（两框架）+ 各仓 finding 证据样例。
 *
 * @param controls 控制项（等保 2.0 + ISO 27001 全量）
 * @param findings 证据样例（来自 baseline / network / secret / vuln / cloud / supplychain 等仓）
 */
public record ComplianceSample(List<ControlItem> controls, List<FindingEvidence> findings) {

    public ComplianceSample {
        controls = controls == null ? List.of() : List.copyOf(controls);
        findings = findings == null ? List.of() : List.copyOf(findings);
    }

    /** 指定框架的控制项。 */
    public List<ControlItem> controlsOf(ComplianceFramework framework) {
        List<ControlItem> out = new java.util.ArrayList<>();
        for (ControlItem c : controls) {
            if (c.framework() == framework) {
                out.add(c);
            }
        }
        return out;
    }

    /** 指定框架 + 目标等级下适用的控制项。 */
    public List<ControlItem> applicableControls(ComplianceFramework framework, int targetLevel) {
        List<ControlItem> out = new java.util.ArrayList<>();
        for (ControlItem c : controlsOf(framework)) {
            if (c.appliesTo(targetLevel)) {
                out.add(c);
            }
        }
        return out;
    }

    /** 证据覆盖的来源仓（去重、保持顺序）。 */
    public List<String> sourceRepos() {
        java.util.LinkedHashSet<String> repos = new java.util.LinkedHashSet<>();
        for (FindingEvidence e : findings) {
            repos.add(e.sourceRepo());
        }
        return List.copyOf(repos);
    }
}
