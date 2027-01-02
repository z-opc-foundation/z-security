package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.AuditEntry;
import com.zifang.z.security.cloud.core.domain.CheckFinding;
import com.zifang.z.security.cloud.core.domain.CheckStatus;
import com.zifang.z.security.cloud.core.domain.CloudAuditReport;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;
import com.zifang.z.security.cloud.core.domain.ExposurePath;

import java.util.ArrayList;
import java.util.List;

/**
 * 云安全审计编排器 —— 把 CSPM 配置检查 + CIEM 权限分析 + 公网暴露路径推演汇总成一份
 * {@link CloudAuditReport}。
 *
 * <p>所有结论均为**只读快照推演**（{@code inferred=true}）：不连云 API、不主动探测、不回写。
 */
public final class CloudAuditor {

    private final CspmChecker cspmChecker;
    private final CiemAnalyzer ciemAnalyzer;
    private final ExposureAnalyzer exposureAnalyzer;

    public CloudAuditor() {
        this(new CspmChecker(), new CiemAnalyzer(), new ExposureAnalyzer());
    }

    public CloudAuditor(CspmChecker cspmChecker, CiemAnalyzer ciemAnalyzer, ExposureAnalyzer exposureAnalyzer) {
        this.cspmChecker = cspmChecker;
        this.ciemAnalyzer = ciemAnalyzer;
        this.exposureAnalyzer = exposureAnalyzer;
    }

    /**
     * 审计一份快照。
     *
     * @param snapshot 快照（含可选 usage）
     * @return 审计报告
     */
    public CloudAuditReport audit(CloudSnapshot snapshot) {
        if (snapshot == null) {
            throw new IllegalArgumentException("快照不能为空");
        }
        List<AuditEntry> all = new ArrayList<>();
        all.addAll(cspmChecker.check(snapshot));
        CiemAnalyzer.Analysis ciem = ciemAnalyzer.analyze(snapshot);
        all.addAll(ciem.entries());
        List<ExposurePath> paths = exposureAnalyzer.analyze(snapshot, ciem.riskyRoleIds());

        List<CheckFinding> findings = new ArrayList<>();
        List<AuditEntry> passed = new ArrayList<>();
        List<AuditEntry> unknown = new ArrayList<>();
        for (AuditEntry e : all) {
            if (e.status() == CheckStatus.FAIL) {
                findings.add(e.toFinding());
            } else if (e.status() == CheckStatus.PASS) {
                passed.add(e);
            } else {
                unknown.add(e);
            }
        }
        return new CloudAuditReport(snapshot.resources().size(), all, findings, passed, unknown, paths, ciem.toView());
    }

    /** 仅 CIEM：分析一组主体（手工构造的 IamPrincipal 列表，供 /api/cloud/ciem 端点用）。 */
    public CiemAnalyzer.Analysis analyzeCiem(List<com.zifang.z.security.cloud.core.domain.IamPrincipal> principals,
                                              java.util.Map<String, List<String>> usage, boolean usagePresent) {
        return ciemAnalyzer.analyze(principals, usage, usagePresent);
    }
}
