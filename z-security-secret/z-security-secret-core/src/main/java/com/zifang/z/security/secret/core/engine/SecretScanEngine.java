package com.zifang.z.security.secret.core.engine;

import com.zifang.z.security.secret.core.domain.AllowlistPolicy;
import com.zifang.z.security.secret.core.domain.Certainty;
import com.zifang.z.security.secret.core.domain.GateVerdict;
import com.zifang.z.security.secret.core.domain.ScanReport;
import com.zifang.z.security.secret.core.domain.ScanSummary;
import com.zifang.z.security.secret.core.domain.ScanTarget;
import com.zifang.z.security.secret.core.domain.SecretFinding;
import com.zifang.z.security.secret.core.domain.SecretKind;
import com.zifang.z.security.secret.core.domain.SecretRule;
import com.zifang.z.security.secret.core.domain.Severity;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 凭据扫描引擎 —— 纯内存、按行扫描、只产出掩码与指纹。
 *
 * <p><b>安全卫生（硬约束）</b>：
 * <ul>
 *   <li>只在内存里比对，<b>不写任何文件、不持久化</b>；</li>
 *   <li><b>不做联网验证</b>（不问 provider 该 key 是否仍有效），所有 finding 的
 *       {@code verified=false}，文案固定「结构命中，未联网验证有效性」；</li>
 *   <li>finding 的证据只有 {@code maskedValue} / {@code contextMasked} / {@code fingerprint}，
 *       <b>永不回显凭据原文</b>。</li>
 * </ul>
 *
 * <p><b>判定口径</b>：
 * <ul>
 *   <li>按行扫描；每行依次跑每条 enabled 规则：regex 命中 → 候选；
 *       同一行重叠区段只留<b>最左最长</b>（同跨度优先结构命中）；</li>
 *   <li>熵规则：token 长度 ≥ minLength（缺省 32）且 Shannon 熵 ≥ 阈值（缺省 4.5）
 *       ⇒ {@link Certainty#SUSPECTED_ENTROPY}，<b>severity 最高 MEDIUM，不冒充 HIGH/CRITICAL</b>；</li>
 *   <li>白名单判定顺序：<b>路径白名单 &gt; 值占位符 / 规则 allowlistPatterns &gt; fingerprint 白名单</b>；
 *       命中任一 ⇒ {@code ignored=true} + 原因，<b>仍出现在报告的已忽略清单里（不静默丢）</b>；</li>
 *   <li>同一文件同一 fingerprint 只报一条（重复出现次数记入 {@code duplicates}）；</li>
 *   <li>准入闸：任一未忽略的 {@code CONFIRMED_PATTERN && CRITICAL/HIGH} ⇒ {@code FAIL}；
 *       仅剩 SUSPECTED_ENTROPY 或 MEDIUM 以下 ⇒ {@code REVIEW}；无 ⇒ {@code PASS}。
 *       <b>熵可疑不能单独判 FAIL</b>（宁降不升，防假阳性滥用）。</li>
 * </ul>
 */
public final class SecretScanEngine {

    /** 只改状态：被忽略的 finding 仍保留在报告里。 */

    /**
     * 扫描一组目标。
     *
     * @param targets   扫描目标（注入内容）
     * @param rules     规则列表（只跑 enabled 的）
     * @param allowlist 白名单策略（null 视为空策略）
     * @return 扫描报告（全量清单含已忽略 + 汇总 + 准入结论）
     */
    public ScanReport scan(List<ScanTarget> targets, List<SecretRule> rules, AllowlistPolicy allowlist) {
        List<ScanTarget> safeTargets = targets == null ? List.of() : targets;
        List<SecretRule> safeRules = rules == null ? List.of() : rules;
        AllowlistPolicy policy = allowlist == null ? AllowlistPolicy.empty() : allowlist;

        Map<String, Pattern> patternCache = new HashMap<>();
        Map<String, Pattern> allowlistCache = new HashMap<>();
        Map<String, Pattern> tokenCache = new HashMap<>();

        List<SecretFinding> all = new ArrayList<>();
        Map<String, Integer> indexByKey = new HashMap<>();
        int scannedFiles = 0;

        for (ScanTarget target : safeTargets) {
            if (target == null) {
                continue;
            }
            scannedFiles++;
            String path = target.path();
            Optional<String> pathHit = policy.matchPath(path);
            String pathReason = pathHit.map(p -> "路径白名单: " + p).orElse(null);

            String[] rawLines = target.content().split("\n", -1);
            for (int li = 0; li < rawLines.length; li++) {
                String line = rawLines[li];
                if (line.endsWith("\r")) {
                    line = line.substring(0, line.length() - 1);
                }
                if (line.isEmpty()) {
                    continue;
                }
                List<Candidate> candidates = collectCandidates(line, safeRules, patternCache, tokenCache);
                if (candidates.isEmpty()) {
                    continue;
                }
                List<Candidate> kept = keepLeftmostLongest(candidates);
                String contextMasked = maskLine(line, kept);
                for (Candidate c : kept) {
                    String value = c.value;
                    String fingerprint = SecretMasker.fingerprint(value);
                    String masked = SecretMasker.mask(value);
                    String ignoreReason = decideIgnore(pathReason, value, c.rule, fingerprint, policy, allowlistCache);

                    String key = path + "\u0000" + fingerprint;
                    Integer existing = indexByKey.get(key);
                    if (existing != null) {
                        SecretFinding old = all.get(existing);
                        all.set(existing, old.withDuplicates(old.duplicates() + 1));
                        continue;
                    }
                    SecretFinding finding = new SecretFinding(
                            findingId(path, fingerprint),
                            path,
                            li + 1,
                            c.start + 1,
                            c.rule.ruleId(),
                            c.rule.kind(),
                            c.severity,
                            c.certainty,
                            masked,
                            fingerprint,
                            contextMasked,
                            false,
                            ignoreReason != null,
                            ignoreReason,
                            0,
                            SecretFinding.NOT_VERIFIED_NOTE);
                    indexByKey.put(key, all.size());
                    all.add(finding);
                }
            }
        }

        ScanSummary summary = summarize(scannedFiles, all);
        GateVerdict verdict = gate(all);
        return new ScanReport(all, summary, verdict);
    }

    /**
     * 对一行收集候选（多规则并行，排序前行内不去重）。
     */
    private List<Candidate> collectCandidates(String line, List<SecretRule> rules,
                                              Map<String, Pattern> patternCache,
                                              Map<String, Pattern> tokenCache) {
        List<Candidate> candidates = new ArrayList<>();
        for (int ri = 0; ri < rules.size(); ri++) {
            SecretRule rule = rules.get(ri);
            if (rule == null || !rule.enabled()) {
                continue;
            }
            if (rule.entropyRule()) {
                collectEntropyCandidates(line, rule, ri, candidates, tokenCache);
            } else {
                collectPatternCandidates(line, rule, ri, candidates, patternCache);
            }
        }
        return candidates;
    }

    private void collectPatternCandidates(String line, SecretRule rule, int ruleOrder,
                                          List<Candidate> out, Map<String, Pattern> cache) {
        Pattern pattern = cache.computeIfAbsent(rule.ruleId() + "\u0000" + rule.pattern(),
                k -> Pattern.compile(rule.pattern()));
        Matcher m = pattern.matcher(line);
        while (m.find()) {
            int start;
            int end;
            String value;
            if (m.groupCount() >= 1 && m.group(1) != null) {
                start = m.start(1);
                end = m.end(1);
                value = m.group(1);
            } else {
                start = m.start();
                end = m.end();
                value = m.group();
            }
            if (value == null || value.isEmpty()) {
                continue;
            }
            out.add(new Candidate(start, end, value, rule, rule.severity(),
                    Certainty.CONFIRMED_PATTERN, ruleOrder));
        }
    }

    private void collectEntropyCandidates(String line, SecretRule rule, int ruleOrder,
                                          List<Candidate> out, Map<String, Pattern> cache) {
        int minLength = rule.effectiveMinLength();
        // 不把 `=` 纳入 token 字符：否则 `KEY=value` 赋值行会整段变成一个 token，
        // 以「最左」吞掉真正的结构命中。base64 的尾部 `=` 填充不参与熵判定。
        Pattern tokenPattern = cache.computeIfAbsent("token:" + minLength,
                k -> Pattern.compile("[A-Za-z0-9+/_-]{" + minLength + ",}"));
        Matcher m = tokenPattern.matcher(line);
        while (m.find()) {
            String token = m.group();
            if (token.length() < minLength) {
                continue;
            }
            if (SecretMasker.shannonEntropy(token) < rule.effectiveEntropyThreshold()) {
                continue;
            }
            // 熵可疑 severity 最高 MEDIUM，不冒充 HIGH/CRITICAL
            Severity severity = capEntropySeverity(rule.severity());
            out.add(new Candidate(m.start(), m.end(), token, rule, severity,
                    Certainty.SUSPECTED_ENTROPY, ruleOrder));
        }
    }

    /** 熵可疑的级别上限：MEDIUM。 */
    static Severity capEntropySeverity(Severity declared) {
        if (declared == Severity.CRITICAL || declared == Severity.HIGH) {
            return Severity.MEDIUM;
        }
        return declared == null ? Severity.MEDIUM : declared;
    }

    /**
     * 同跨度去重：只留最左最长；同起点长的优先；同跨度结构命中优先于熵可疑。
     */
    static List<Candidate> keepLeftmostLongest(List<Candidate> candidates) {
        List<Candidate> sorted = new ArrayList<>(candidates);
        sorted.sort(Comparator
                .comparingInt((Candidate c) -> c.start)
                .thenComparing(Comparator.comparingInt((Candidate c) -> c.end).reversed())
                .thenComparingInt(c -> c.certainty == Certainty.CONFIRMED_PATTERN ? 0 : 1)
                .thenComparingInt(c -> c.ruleOrder));
        List<Candidate> kept = new ArrayList<>();
        int lastEnd = -1;
        for (Candidate c : sorted) {
            if (c.start < lastEnd) {
                continue;
            }
            kept.add(c);
            lastEnd = c.end;
        }
        return kept;
    }

    /** 把行内所有命中区段替换为掩码。 */
    static String maskLine(String line, List<Candidate> kept) {
        if (kept.isEmpty()) {
            return line;
        }
        StringBuilder out = new StringBuilder();
        int cursor = 0;
        for (Candidate c : kept) {
            if (c.start < cursor || c.end > line.length() || c.start > c.end) {
                continue;
            }
            out.append(line, cursor, c.start);
            out.append(SecretMasker.mask(line.substring(c.start, c.end)));
            cursor = c.end;
        }
        out.append(line, cursor, line.length());
        return out.toString();
    }

    /**
     * 白名单判定（顺序固定）：路径白名单 > 值占位符 / 规则 allowlistPatterns > fingerprint 白名单。
     *
     * @return 忽略原因；null 表示未命中任何白名单
     */
    private String decideIgnore(String pathReason, String value, SecretRule rule, String fingerprint,
                                AllowlistPolicy policy, Map<String, Pattern> cache) {
        if (pathReason != null) {
            return pathReason;
        }
        for (String pattern : rule.allowlistPatterns()) {
            if (matches(pattern, value, cache)) {
                return "规则占位符白名单: " + pattern;
            }
        }
        for (String pattern : policy.placeholderPatterns()) {
            if (matches(pattern, value, cache)) {
                return "全局占位符白名单: " + pattern;
            }
        }
        if (policy.fingerprintWhitelist().contains(fingerprint)) {
            return "指纹白名单: " + fingerprint;
        }
        return null;
    }

    private static boolean matches(String regex, String value, Map<String, Pattern> cache) {
        Pattern p = cache.computeIfAbsent(regex, Pattern::compile);
        return p.matcher(value).find();
    }

    private static ScanSummary summarize(int scannedFiles, List<SecretFinding> all) {
        Map<Severity, Integer> bySeverity = new EnumMap<>(Severity.class);
        Map<SecretKind, Integer> byKind = new EnumMap<>(SecretKind.class);
        Map<Certainty, Integer> byCertainty = new EnumMap<>(Certainty.class);
        int active = 0;
        int ignored = 0;
        int duplicates = 0;
        for (SecretFinding f : all) {
            bySeverity.merge(f.severity(), 1, Integer::sum);
            byKind.merge(f.kind(), 1, Integer::sum);
            byCertainty.merge(f.certainty(), 1, Integer::sum);
            if (f.ignored()) {
                ignored++;
            } else {
                active++;
            }
            duplicates += f.duplicates();
        }
        return new ScanSummary(scannedFiles, all.size(), active, ignored, duplicates,
                bySeverity, byKind, byCertainty);
    }

    /**
     * 准入闸：任一未忽略的 CONFIRMED_PATTERN && CRITICAL/HIGH ⇒ FAIL；
     * 否则任一无忽略项 ⇒ REVIEW；无 ⇒ PASS。熵可疑永不单独判 FAIL。
     */
    static GateVerdict gate(List<SecretFinding> all) {
        boolean hasBlocking = false;
        boolean hasActive = false;
        for (SecretFinding f : all) {
            if (f.ignored()) {
                continue;
            }
            hasActive = true;
            if (f.certainty() == Certainty.CONFIRMED_PATTERN && f.severity().blockingLevel()) {
                hasBlocking = true;
            }
        }
        if (hasBlocking) {
            return GateVerdict.FAIL;
        }
        return hasActive ? GateVerdict.REVIEW : GateVerdict.PASS;
    }

    /** 稳定可复现的 findingId：路径 + 指纹派生。 */
    static String findingId(String path, String fingerprint) {
        return "SF-" + SecretMasker.fingerprint(path + "\u0000" + fingerprint);
    }

    /**
     * 行内候选命中。
     *
     * @param start     起点（0-based，含）
     * @param end       终点（0-based，不含）
     * @param value     原始值（只在内存里用于掩码 / 指纹计算，绝不进报告）
     * @param rule      规则
     * @param severity  生效级别
     * @param certainty 确定性
     * @param ruleOrder 规则声明顺序（同跨度消歧）
     */
    record Candidate(int start, int end, String value, SecretRule rule,
                     Severity severity, Certainty certainty, int ruleOrder) {
    }
}
