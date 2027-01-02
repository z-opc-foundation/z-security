package com.zifang.z.security.baseline.core.engine;

import com.zifang.z.security.baseline.core.domain.BaselineReport;
import com.zifang.z.security.baseline.core.domain.BaselineRule;
import com.zifang.z.security.baseline.core.domain.CheckKind;
import com.zifang.z.security.baseline.core.domain.CheckStatus;
import com.zifang.z.security.baseline.core.domain.Finding;
import com.zifang.z.security.baseline.core.domain.OsFamily;
import com.zifang.z.security.baseline.core.expectation.Expectation;
import com.zifang.z.security.baseline.core.probe.SystemProbe;

import java.util.List;

/**
 * 基线引擎 —— 逐条规则取事实、判定、出结论。
 *
 * <p>判定口径（写死在这里，规则文件改不了）：
 * <ul>
 *   <li>事实取不到 ⇒ {@code UNKNOWN}，**不判 FAIL、不扣分**；</li>
 *   <li>事实取到但与期望不符 ⇒ {@code FAIL}，按级别扣分；</li>
 *   <li>{@code INVENTORY} 类规则只列现状，恒为 {@code PASS}（它是清单不是判决）。</li>
 * </ul>
 *
 * <p>每条规则有「匹配值」与「展示值」两个口径：匹配值喂给判定式，展示值进报告。
 * 例如路径存在时匹配值为 {@code present}（非空 ⇒ 满足 {@code present} 判定），
 * 展示值为「存在」——这样规则写起来是英文语义、报告读起来是中文事实。
 */
public final class BaselineEngine {

    /** 命令因权限不足被拒的措辞（命中即判 UNKNOWN，不判 FAIL）。 */
    private static final List<String> PRIVILEGE_REFUSAL_MARKERS = List.of(
            "administrator access",
            "permission denied",
            "must be root",
            "operation not permitted",
            "requires root");

    private final List<BaselineRule> rules;
    private final SystemProbe probe;

    public BaselineEngine(List<BaselineRule> rules, SystemProbe probe) {
        if (rules == null || probe == null) {
            throw new IllegalArgumentException("规则库与探针不能为空");
        }
        this.rules = List.copyOf(rules);
        this.probe = probe;
    }

    /** 扫描本机。 */
    public BaselineReport scanCurrentHost() {
        return scan(probe.currentOs());
    }

    /**
     * 扫描指定 OS 族（只跑该 OS 的规则）。
     *
     * @param target 目标 OS
     * @return 扫描报告
     */
    public BaselineReport scan(OsFamily target) {
        List<Finding> findings = rules.stream()
                .filter(rule -> rule.os() == target)
                .map(this::evaluate)
                .toList();
        return BaselineReport.of(target.key(), findings);
    }

    /** 当前引擎装载的规则（只读）。 */
    public List<BaselineRule> rules() {
        return rules;
    }

    private Finding evaluate(BaselineRule rule) {
        Expectation expectation = Expectation.parse(rule.expect());
        return switch (rule.kind()) {
            case COMMAND -> commandVerdict(rule, expectation);
            case FILE_CONFIG -> fileConfigVerdict(rule, expectation);
            case FILE_MODE -> fileModeVerdict(rule, expectation);
            case PATH -> pathVerdict(rule, expectation);
            case PROCESS -> processVerdict(rule, expectation);
            case INVENTORY -> inventory(rule);
        };
    }

    /** 命令输出：null = 取不到事实（命令缺失/超时）；空串 = 事实是「无输出」。 */
    private Finding commandVerdict(BaselineRule rule, Expectation expectation) {
        String output = probe.exec(rule.target());
        if (output == null) {
            return unknown(rule, expectation, "命令执行失败或超时");
        }
        String actual = output.trim();
        if (isPrivilegeRefusal(actual)) {
            // 命令被权限挡住 = 判不了，不是「不合规」：硬判 FAIL 会凭空造出整改工单。
            return unknown(rule, expectation, "需要更高权限才能判定: " + firstLine(actual));
        }
        return verdict(rule, expectation, actual, actual);
    }

    /** 命令是否因权限不足被拒（各系统措辞不同，取小写包含匹配）。 */
    private static boolean isPrivilegeRefusal(String output) {
        String lower = output.toLowerCase(java.util.Locale.ROOT);
        for (String marker : PRIVILEGE_REFUSAL_MARKERS) {
            if (lower.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private static String firstLine(String text) {
        int newline = text.indexOf('\n');
        return newline > 0 ? text.substring(0, newline).trim() : text;
    }

    /**
     * 配置文件取值 —— {@code target} 写成 {@code 路径|键} 时取该键的值，否则整份内容。
     *
     * <p>键未配置 ⇒ {@code UNKNOWN}（判不了）：默认值因发行版而异，硬判 FAIL 会误伤。
     */
    private Finding fileConfigVerdict(BaselineRule rule, Expectation expectation) {
        String path = rule.target();
        String key = null;
        int separator = path.indexOf('|');
        if (separator > 0) {
            key = path.substring(separator + 1).trim();
            path = path.substring(0, separator).trim();
        }
        String content = probe.readFile(path);
        if (content == null) {
            return unknown(rule, expectation, "配置文件不可读: " + path);
        }
        if (key == null) {
            return verdict(rule, expectation, content.trim(), content.trim());
        }
        for (String line : content.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            int delimiter = firstSeparator(trimmed);
            if (delimiter <= 0) {
                continue;
            }
            String name = trimmed.substring(0, delimiter).trim();
            if (name.equalsIgnoreCase(key)) {
                String value = trimmed.substring(delimiter + 1).trim();
                if (value.startsWith("=")) {
                    value = value.substring(1).trim();
                }
                return verdict(rule, expectation, value, value);
            }
        }
        return unknown(rule, expectation, "配置项未设置: " + key);
    }

    /**
     * 找配置项名与值之间的分隔符 —— 兼容 {@code Key value}（sshd_config 风格）
     * 与 {@code Key=value}（sysctl / 环境变量风格）两种写法。
     */
    private static int firstSeparator(String line) {
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '=' || c == ' ' || c == '\t') {
                return i;
            }
        }
        return -1;
    }

    private Finding fileModeVerdict(BaselineRule rule, Expectation expectation) {
        String mode = probe.fileMode(rule.target());
        if (mode == null) {
            return unknown(rule, expectation, "文件不可读或不存在: " + rule.target());
        }
        return verdict(rule, expectation, mode, mode);
    }

    private Finding pathVerdict(BaselineRule rule, Expectation expectation) {
        boolean exists = probe.pathExists(rule.target());
        // 匹配值：存在⇒"present"（非空），不存在⇒""（空）——正好对上 present / absent 两种判定。
        return verdict(rule, expectation, exists ? "present" : "", exists ? "存在" : "不存在");
    }

    private Finding processVerdict(BaselineRule rule, Expectation expectation) {
        Boolean running = probe.processRunning(rule.target());
        if (running == null) {
            return unknown(rule, expectation, "进程状态不可判定: " + rule.target());
        }
        return verdict(rule, expectation, running ? "running" : "stopped", running ? "运行中" : "未运行/未安装");
    }

    private Finding verdict(BaselineRule rule, Expectation expectation, String matchValue, String displayValue) {
        CheckStatus status = expectation.matches(matchValue) ? CheckStatus.PASS : CheckStatus.FAIL;
        return new Finding(rule.id(), rule.title(), rule.os(), rule.severity(), rule.category(),
                status, displayValue, expectation.spec(), rule.remediation(), rule.references());
    }

    private Finding unknown(BaselineRule rule, Expectation expectation, String reason) {
        return new Finding(rule.id(), rule.title(), rule.os(), rule.severity(), rule.category(),
                CheckStatus.UNKNOWN, reason, expectation.spec(), rule.remediation(), rule.references());
    }

    private Finding inventory(BaselineRule rule) {
        String output = probe.exec(rule.target());
        if (output == null) {
            return new Finding(rule.id(), rule.title(), rule.os(), rule.severity(), rule.category(),
                    CheckStatus.UNKNOWN, "采集失败", "inventory", rule.remediation(), rule.references());
        }
        return new Finding(rule.id(), rule.title(), rule.os(), rule.severity(), rule.category(),
                CheckStatus.PASS, output.trim(), "inventory", rule.remediation(), rule.references());
    }
}
