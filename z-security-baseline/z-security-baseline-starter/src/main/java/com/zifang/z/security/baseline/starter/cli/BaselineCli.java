package com.zifang.z.security.baseline.starter.cli;

import com.zifang.z.security.baseline.core.domain.BaselineReport;
import com.zifang.z.security.baseline.core.domain.BaselineRule;
import com.zifang.z.security.baseline.core.domain.OsFamily;
import com.zifang.z.security.baseline.core.engine.BaselineEngine;
import com.zifang.z.security.baseline.core.probe.LocalSystemProbe;
import com.zifang.z.security.baseline.core.probe.SystemProbe;
import com.zifang.z.security.baseline.core.report.JsonReportWriter;
import com.zifang.z.security.baseline.core.report.MarkdownReportWriter;
import com.zifang.z.security.baseline.core.rule.RuleCatalog;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 基线扫描 CLI —— 终端上直接跑一次基线体检。
 *
 * <pre>
 *   java -jar z-security-baseline-starter.jar --os=linux --format=md
 *   java -jar z-security-baseline-starter.jar --format=json --out=/tmp/baseline.json
 * </pre>
 *
 * <p>退出码给 CI 用：{@code 0} 无不通过项、{@code 1} 有不通过项、{@code 2} 参数错误。
 */
public final class BaselineCli {

    private BaselineCli() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.out));
    }

    /**
     * 执行一次扫描（可测入口：把参数与输出流都交进来，不碰 System.exit）。
     *
     * @param args 命令行参数
     * @param out  输出流
     * @return 退出码
     */
    public static int run(String[] args, PrintStream out) {
        Map<String, String> options = new LinkedHashMap<>();
        for (String arg : args) {
            if (arg == null || !arg.startsWith("--")) {
                printUsage(out);
                return 2;
            }
            int equals = arg.indexOf('=');
            if (equals < 0) {
                if ("--help".equals(arg)) {
                    printUsage(out);
                    return 0;
                }
                printUsage(out);
                return 2;
            }
            options.put(arg.substring(2, equals), arg.substring(equals + 1));
        }

        OsFamily target;
        try {
            target = options.containsKey("os") ? OsFamily.fromKey(options.get("os")) : new LocalSystemProbe().currentOs();
        } catch (IllegalArgumentException e) {
            out.println("参数错误: " + e.getMessage());
            printUsage(out);
            return 2;
        }

        List<BaselineRule> rules = new ArrayList<>(RuleCatalog.loadBuiltin());
        String rulesDir = options.get("rules");
        if (rulesDir != null && !rulesDir.isBlank()) {
            try {
                rules.addAll(RuleCatalog.loadFromDirectory(Path.of(rulesDir)));
            } catch (IOException | IllegalArgumentException e) {
                out.println("规则目录加载失败: " + e.getMessage());
                return 2;
            }
        }

        SystemProbe probe = new LocalSystemProbe();
        BaselineReport report = new BaselineEngine(rules, probe).scan(target);

        String format = options.getOrDefault("format", "md");
        String content;
        if ("json".equalsIgnoreCase(format)) {
            content = new JsonReportWriter().write(report);
        } else if ("md".equalsIgnoreCase(format)) {
            content = new MarkdownReportWriter().write(report);
        } else {
            out.println("参数错误: format 只支持 md / json");
            return 2;
        }

        String output = options.get("out");
        if (output != null && !output.isBlank()) {
            try {
                Files.writeString(Path.of(output), content, StandardCharsets.UTF_8);
                out.println("报告已写入: " + output);
            } catch (IOException e) {
                out.println("报告写入失败: " + e.getMessage());
                return 2;
            }
        } else {
            out.print(content);
        }

        return report.failed() == 0 ? 0 : 1;
    }

    private static void printUsage(PrintStream out) {
        out.println("终端基线扫描 CLI");
        out.println("  --os=<linux|macos|windows>  目标 OS（默认=当前系统）");
        out.println("  --format=<md|json>            报告格式（默认 md）");
        out.println("  --out=<path>                  报告输出文件（默认 stdout）");
        out.println("  --rules=<dir>                 扩展规则目录（与内置规则合并）");
        out.println("  --help                        显示本帮助");
        out.println("退出码: 0 无不通过项 / 1 有不通过项 / 2 参数错误");
    }
}
