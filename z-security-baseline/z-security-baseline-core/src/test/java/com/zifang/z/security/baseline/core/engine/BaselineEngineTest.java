package com.zifang.z.security.baseline.core.engine;

import com.zifang.z.security.baseline.core.domain.BaselineReport;
import com.zifang.z.security.baseline.core.domain.BaselineRule;
import com.zifang.z.security.baseline.core.domain.CheckKind;
import com.zifang.z.security.baseline.core.domain.CheckStatus;
import com.zifang.z.security.baseline.core.domain.Finding;
import com.zifang.z.security.baseline.core.domain.OsFamily;
import com.zifang.z.security.baseline.core.domain.Severity;
import com.zifang.z.security.baseline.core.probe.FakeSystemProbe;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BaselineEngineTest {

    private static BaselineRule rule(String id, CheckKind kind, String target, String expect, Severity severity) {
        return new BaselineRule(id, "规则 " + id, OsFamily.LINUX, severity, "加固", kind, target, expect, "整改建议", List.of("测试依据"));
    }

    @Test
    void compliantRuleIsPass() {
        FakeSystemProbe probe = new FakeSystemProbe()
                .file("/etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\n");
        BaselineEngine engine = new BaselineEngine(
                List.of(rule("T-001", CheckKind.FILE_CONFIG, "/etc/ssh/sshd_config|PermitRootLogin", "notEquals:yes", Severity.HIGH)),
                probe);

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(1, report.total());
        assertEquals(0, report.failed());
        assertEquals(100, report.score());
        assertEquals("PASS", report.findings().get(0).status().name());
    }

    @Test
    void nonCompliantRuleFailsAndCostsScore() {
        FakeSystemProbe probe = new FakeSystemProbe()
                .file("/etc/ssh/sshd_config", "PermitRootLogin yes\n");
        BaselineEngine engine = new BaselineEngine(
                List.of(rule("T-001", CheckKind.FILE_CONFIG, "/etc/ssh/sshd_config|PermitRootLogin", "notEquals:yes", Severity.HIGH)),
                probe);

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(1, report.failed());
        assertEquals(90, report.score());
        assertEquals("B", report.grade());
        assertEquals(Severity.HIGH, report.highestFailedSeverity());
    }

    @Test
    void missingFileIsUnknownNotFail() {
        BaselineEngine engine = new BaselineEngine(
                List.of(rule("T-001", CheckKind.FILE_CONFIG, "/etc/ssh/sshd_config|PermitRootLogin", "notEquals:yes", Severity.HIGH)),
                new FakeSystemProbe());

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(0, report.failed());
        assertEquals(1, report.unknown());
        assertEquals(100, report.score());
        assertEquals(CheckStatus.UNKNOWN, report.findings().get(0).status());
    }

    @Test
    void unsetConfigKeyIsUnknown() {
        FakeSystemProbe probe = new FakeSystemProbe().file("/etc/ssh/sshd_config", "# 只写了注释\n");
        BaselineEngine engine = new BaselineEngine(
                List.of(rule("T-001", CheckKind.FILE_CONFIG, "/etc/ssh/sshd_config|PermitRootLogin", "notEquals:yes", Severity.HIGH)),
                probe);

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(CheckStatus.UNKNOWN, report.findings().get(0).status());
        assertTrue(report.findings().get(0).actual().contains("未设置"));
    }

    @Test
    void fileModeMismatchFails() {
        FakeSystemProbe probe = new FakeSystemProbe().mode("/etc/shadow", "644");
        BaselineEngine engine = new BaselineEngine(
                List.of(rule("T-002", CheckKind.FILE_MODE, "/etc/shadow", "equals:600", Severity.HIGH)),
                probe);

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(1, report.failed());
        assertEquals("644", report.findings().get(0).actual());
    }

    @Test
    void runningProcessIsDetectedAndAbsentProcessPasses() {
        FakeSystemProbe probe = new FakeSystemProbe()
                .process("rpcbind", true)
                .process("avahi-daemon", false);
        BaselineEngine engine = new BaselineEngine(List.of(
                rule("T-003", CheckKind.PROCESS, "rpcbind", "notEquals:running", Severity.MEDIUM),
                rule("T-004", CheckKind.PROCESS, "avahi-daemon", "notEquals:running", Severity.LOW)), probe);

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(1, report.failed());
        assertEquals(96, report.score());
    }

    @Test
    void unknownProcessStateDoesNotFail() {
        BaselineEngine engine = new BaselineEngine(
                List.of(rule("T-005", CheckKind.PROCESS, "unknownd", "notEquals:running", Severity.MEDIUM)),
                new FakeSystemProbe());

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(0, report.failed());
        assertEquals(1, report.unknown());
    }

    @Test
    void pathCheckUsesPresenceSemantics() {
        FakeSystemProbe probe = new FakeSystemProbe().path("/etc/ssh");
        BaselineEngine engine = new BaselineEngine(List.of(
                rule("T-006", CheckKind.PATH, "/etc/ssh", "present", Severity.MEDIUM),
                rule("T-007", CheckKind.PATH, "/etc/nowhere", "absent", Severity.MEDIUM)), probe);

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(0, report.failed());
        assertEquals(2, report.statusCounts().get(CheckStatus.PASS));
    }

    @Test
    void inventoryRuleAlwaysPassesAndKeepsListing() {
        FakeSystemProbe probe = new FakeSystemProbe().command("ls /tmp", "a\nb");
        BaselineEngine engine = new BaselineEngine(
                List.of(rule("T-008", CheckKind.INVENTORY, "ls /tmp", "inventory", Severity.LOW)), probe);

        BaselineReport report = engine.scan(OsFamily.LINUX);

        Finding finding = report.findings().get(0);
        assertEquals(CheckStatus.PASS, finding.status());
        assertEquals("a\nb", finding.actual());
    }

    @Test
    void privilegeRefusalIsUnknownNotFail() {
        FakeSystemProbe probe = new FakeSystemProbe()
                .command("systemsetup -getremotelogin", "You need administrator access to run this tool... exiting!");
        BaselineEngine engine = new BaselineEngine(
                List.of(rule("T-012", CheckKind.COMMAND, "systemsetup -getremotelogin", "contains:Off", Severity.MEDIUM)),
                probe);

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(0, report.failed());
        assertEquals(1, report.unknown());
        assertTrue(report.findings().get(0).actual().contains("更高权限"));
    }

    @Test
    void scanOnlyRunsRulesOfTargetOs() {
        BaselineEngine engine = new BaselineEngine(List.of(
                rule("T-009", CheckKind.COMMAND, "uname", "contains:Linux", Severity.LOW),
                new BaselineRule("T-010", "Windows 规则", OsFamily.WINDOWS, Severity.LOW, "加固",
                        CheckKind.COMMAND, "ver", "contains:Windows", "整改", List.of())), new FakeSystemProbe());

        BaselineReport report = engine.scan(OsFamily.LINUX);

        assertEquals(1, report.total());
        assertEquals("T-009", report.findings().get(0).ruleId());
    }

    @Test
    void scanCurrentHostUsesProbeOs() {
        FakeSystemProbe probe = new FakeSystemProbe().os(OsFamily.MACOS);
        BaselineEngine engine = new BaselineEngine(List.of(
                new BaselineRule("T-011", "mac 规则", OsFamily.MACOS, Severity.LOW, "加固",
                        CheckKind.COMMAND, "sw_vers", "contains:mac", "整改", List.of())), probe);

        BaselineReport report = engine.scanCurrentHost();

        assertEquals(1, report.total());
        assertEquals("macos", report.target());
    }
}
