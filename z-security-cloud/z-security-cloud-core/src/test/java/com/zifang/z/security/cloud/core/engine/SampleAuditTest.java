package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.CloudAuditReport;
import com.zifang.z.security.cloud.core.domain.CloudSample;
import com.zifang.z.security.cloud.core.domain.ExposurePath;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 内置样例固定期望（与 README / 计划书口径对齐，数量变化必须同步改这里）。
 */
class SampleAuditTest {

    private final CloudSampleLoader loader = new CloudSampleLoader();

    @Test
    void builtinSampleHasFixedShape() {
        CloudSample sample = loader.load();
        assertEquals(16, sample.resources().size(), "内置快照 16 个资源");
        assertEquals(16, sample.resourceCount());
        assertEquals(4, sample.usagePrincipals(), "usage 覆盖 4 个 principal");
        assertEquals(7, sample.usageActions(), "usage 动作总数 7");
        assertTrue(sample.snapshot().usagePresent());
    }

    @Test
    void builtinSampleAuditHasFixedExpectations() {
        CloudAuditReport report = new CloudAuditor().audit(loader.load().snapshot());
        var summary = report.summaryView();
        assertEquals(16, summary.get("resources"));
        assertEquals(75, summary.get("checks"), "33 CSPM + 42 CIEM = 75 条审计条目");
        assertEquals(21, summary.get("totalFindings"));
        assertEquals(7, summary.get("critical"));
        assertEquals(8, summary.get("high"));
        assertEquals(3, summary.get("medium"));
        assertEquals(2, summary.get("low"));
        assertEquals(1, summary.get("info"));
        assertEquals(45, summary.get("passed"));
        assertEquals(9, summary.get("unknown"), "UNKNOWN 单列 9 条");
        assertEquals(66, summary.get("passRateDenominator"), "分母 = PASS + FAIL = 45 + 21");
        assertEquals(45.0 / 66.0, (double) summary.get("passRate"), 1e-9);
        assertEquals(3, summary.get("exposurePaths"));
    }

    @Test
    void builtinSampleHasPositivePassUnknownAndExposure() {
        CloudAuditReport report = new CloudAuditor().audit(loader.load().snapshot());
        assertTrue(!report.passed().isEmpty(), "PASS > 0");
        assertTrue(!report.unknownItems().isEmpty(), "UNKNOWN ≥ 1");
        assertTrue(!report.exposurePaths().isEmpty(), "exposurePaths ≥ 1");
        assertTrue(report.findings().stream().allMatch(f -> f.inferred()), "全部 inferred");
        assertTrue(report.exposurePaths().stream().allMatch(ExposurePath::inferred), "暴露路径全部 inferred");
        assertTrue(report.unknownItems().stream().allMatch(
                e -> e.status() == com.zifang.z.security.cloud.core.domain.CheckStatus.UNKNOWN));
    }

    @Test
    void builtinSampleKeyFindings() {
        CloudAuditReport report = new CloudAuditor().audit(loader.load().snapshot());
        assertTrue(report.findings().stream().anyMatch(f -> "acct-root".equals(f.resourceId())
                && f.kind() == com.zifang.z.security.cloud.core.domain.CheckKind.ROOT_ACCOUNT_NO_MFA));
        assertTrue(report.findings().stream().anyMatch(f -> "acct-root".equals(f.resourceId())
                && f.kind() == com.zifang.z.security.cloud.core.domain.CheckKind.ACCESS_KEY_STALE));
        assertTrue(report.findings().stream().anyMatch(f -> "iam-admin-bot".equals(f.resourceId())
                && f.kind() == com.zifang.z.security.cloud.core.domain.CheckKind.ANY_ADMIN_PERMISSION));
        assertTrue(report.findings().stream().anyMatch(f -> "iam-overpriv-app".equals(f.resourceId())
                && f.kind() == com.zifang.z.security.cloud.core.domain.CheckKind.OVERLY_PERMISSIVE_POLICY));
        assertTrue(report.findings().stream().anyMatch(f -> "iam-overpriv-app".equals(f.resourceId())
                && f.kind() == com.zifang.z.security.cloud.core.domain.CheckKind.UNUSED_PERMISSION));
        assertTrue(report.findings().stream().anyMatch(f -> "iam-batch-job".equals(f.resourceId())
                && f.kind() == com.zifang.z.security.cloud.core.domain.CheckKind.UNUSED_PERMISSION));
        assertEquals(1, report.ciem().get("unassessableCount"));
        assertTrue(report.findings().stream().anyMatch(f -> "sg-bastion-open".equals(f.resourceId())
                && f.kind() == com.zifang.z.security.cloud.core.domain.CheckKind.SECURITY_GROUP_ADMIN_PORT_EXPOSED));
        assertTrue(report.findings().stream().anyMatch(f -> "sg-bastion-open".equals(f.resourceId())
                && f.kind() == com.zifang.z.security.cloud.core.domain.CheckKind.SECURITY_GROUP_ALL_PORTS_OPEN));
        assertTrue(report.findings().stream().anyMatch(f -> "sg-web-https".equals(f.resourceId())
                && f.kind() == com.zifang.z.security.cloud.core.domain.CheckKind.SECURITY_GROUP_OPEN_TO_WORLD
                && f.severity() == com.zifang.z.security.cloud.core.domain.Severity.INFO));
        assertTrue(report.passed().stream().anyMatch(e -> "s3-app-logs".equals(e.resourceId())));
        assertTrue(report.passed().stream().anyMatch(e -> "pod-api".equals(e.resourceId())));
        assertTrue(report.passed().stream().anyMatch(e -> "s3-unknown-bucket".equals(e.resourceId())
                && "C-01".equals(e.checkId())), "缺字段桶的 owner 标签仍可判 PASS");
        assertTrue(report.unknownItems().stream().anyMatch(e -> "s3-unknown-bucket".equals(e.resourceId())));
        assertTrue(report.unknownItems().stream().anyMatch(e -> "pod-incomplete".equals(e.resourceId())));
        assertTrue(report.exposurePaths().stream().anyMatch(p -> "ec2-bastion".equals(p.targetResourceId())
                && "privilege-escalation".equals(p.kind())));
        assertTrue(report.exposurePaths().stream().anyMatch(p -> "ec2-web".equals(p.targetResourceId())
                && p.severity() == com.zifang.z.security.cloud.core.domain.Severity.INFO));
    }

    @Test
    void parserRejectsNullSnapshot() {
        assertNotNull(new CloudAuditor());
        assertThrows(IllegalArgumentException.class, () -> new CloudAuditor().audit((com.zifang.z.security.cloud.core.domain.CloudSnapshot) null));
    }
}
