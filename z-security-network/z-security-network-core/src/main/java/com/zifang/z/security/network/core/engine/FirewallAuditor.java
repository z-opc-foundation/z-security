package com.zifang.z.security.network.core.engine;

import com.zifang.z.security.network.core.domain.AuditFinding;
import com.zifang.z.security.network.core.domain.DefaultPolicy;
import com.zifang.z.security.network.core.domain.ExposureEntry;
import com.zifang.z.security.network.core.domain.FindingKind;
import com.zifang.z.security.network.core.domain.Ipv4Cidr;
import com.zifang.z.security.network.core.domain.FirewallRule;
import com.zifang.z.security.network.core.domain.MatchResult;
import com.zifang.z.security.network.core.domain.MatchValue;
import com.zifang.z.security.network.core.domain.NetworkAuditReport;
import com.zifang.z.security.network.core.domain.PortRange;
import com.zifang.z.security.network.core.domain.Protocol;
import com.zifang.z.security.network.core.domain.RuleAction;
import com.zifang.z.security.network.core.domain.Ruleset;
import com.zifang.z.security.network.core.domain.SegmentationPolicy;
import com.zifang.z.security.network.core.domain.Severity;
import com.zifang.z.security.network.core.domain.Zone;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 防火墙策略审计引擎。
 *
 * <p>口径（改代码必须守住）：
 * <ul>
 *   <li><b>首条命中即停</b>：规则按 order 顺序匹配，LOG 只记录不终止；不在前面命中的规则永远不会生效；</li>
 *   <li><b>包含判定判不出就不出结论</b>：遮蔽/冗余只在 CIDR、协议、端口都能完整包含时才判；</li>
 *   <li><b>缺省策略未声明 ⇒ UNKNOWN</b>，不假设 deny；</li>
 *   <li><b>暴露面是规则推断</b>（inferred=true），不代表实测可达。</li>
 * </ul>
 */
public class FirewallAuditor {

    /** 管理 / 数据面端口（公网可达判 CRITICAL）。 */
    private static final Set<Integer> ADMIN_PORTS = Set.of(22, 3389, 3306, 5432, 6379, 27017, 9200, 11211);
    /** 公共服务端口（公网可达判 INFO）。 */
    private static final Set<Integer> PUBLIC_PORTS = Set.of(80, 443);

    /**
     * 审计一套规则表。
     *
     * @param ruleset      规则表
     * @param segmentation 分段策略（可空）
     * @return 审计报告
     */
    public NetworkAuditReport audit(Ruleset ruleset, SegmentationPolicy segmentation) {
        List<AuditFinding> findings = new ArrayList<>();
        List<ExposureEntry> exposure = new ArrayList<>();
        List<FirewallRule> rules = ruleset.rules();
        SegmentationPolicy seg = segmentation == null ? SegmentationPolicy.empty() : segmentation;

        for (int i = 0; i < rules.size(); i++) {
            FirewallRule rule = rules.get(i);
            if (!rule.enabled()) {
                continue;
            }
            validateZones(ruleset, rule, findings);
            checkAnyAllow(rule, findings);
            checkExposure(ruleset, rule, exposure, findings);
            checkLog(rule, findings);
            checkShadowing(rules, i, rule, findings);
            checkSegmentation(rule, seg, findings);
        }
        checkDefaultPolicy(ruleset, findings);
        checkRequiredFlows(rules, seg, findings);
        return new NetworkAuditReport(ruleset.rules().size(), findings, exposure, ruleset.defaultPolicy());
    }

    /**
     * 按首条命中语义匹配一条流量（只看地址/协议/端口，不看区域）。
     *
     * @param ruleset  规则表
     * @param srcIp    源 IPv4 地址
     * @param dstIp    目的 IPv4 地址
     * @param protocol 协议
     * @param port     目的端口
     * @return 匹配结果
     */
    public MatchResult match(Ruleset ruleset, String srcIp, String dstIp, Protocol protocol, int port) {
        if (port < 0 || port > PortRange.MAX_PORT) {
            throw new IllegalArgumentException("端口必须在 0..65535：" + port);
        }
        Ipv4Cidr.parseAddress(srcIp);
        Ipv4Cidr.parseAddress(dstIp);
        List<String> logRules = new ArrayList<>();
        for (FirewallRule rule : ruleset.rules()) {
            if (!rule.enabled()) {
                continue;
            }
            if (!rule.src().containsAddress(srcIp) || !rule.dst().containsAddress(dstIp)) {
                continue;
            }
            if (!rule.protocol().covers(protocol) || !rule.ports().contains(port)) {
                continue;
            }
            if (rule.action() == RuleAction.LOG) {
                logRules.add(rule.ruleId());
                continue;
            }
            String input = srcIp + " -> " + dstIp + " " + protocol + "/" + port;
            return new MatchResult(input, rule.ruleId(), rule.action(), logRules,
                    ruleset.defaultPolicy().name(), "首条命中即停（按规则 order 升序）");
        }
        RuleAction action = switch (ruleset.defaultPolicy()) {
            case DECLARED_DENY -> RuleAction.DENY;
            case DECLARED_ALLOW -> RuleAction.ALLOW;
            default -> null;
        };
        String note = ruleset.defaultPolicy() == DefaultPolicy.UNKNOWN
                ? "无规则命中，且规则表未声明缺省策略 ⇒ 兜底行为未知（不假设 deny）"
                : "无规则命中，按已声明的缺省策略";
        return new MatchResult(srcIp + " -> " + dstIp + " " + protocol + "/" + port,
                null, action, logRules, ruleset.defaultPolicy().name(), note);
    }

    private static void validateZones(Ruleset ruleset, FirewallRule rule, List<AuditFinding> findings) {
        if (ruleset.zones().isEmpty()) {
            return;
        }
        if (ruleset.zone(rule.fromZone()).isEmpty() || ruleset.zone(rule.toZone()).isEmpty()) {
            findings.add(new AuditFinding(FindingKind.UNSUPPORTED_VALUE, Severity.MEDIUM, rule.ruleId(),
                    "规则引用未登记区域：" + rule.fromZone() + " -> " + rule.toZone()
                            + "（未登记区域不按互联网可达推断，也不假设可信）",
                    "在 zones 中补登记该区域或修正规则 fromZone/toZone", true));
        }
    }

    private static void checkAnyAllow(FirewallRule rule, List<AuditFinding> findings) {
        if (rule.action() == RuleAction.ALLOW && rule.src().isAny() && rule.dst().isAny() && rule.ports().isAny()) {
            findings.add(new AuditFinding(FindingKind.ANY_ALLOW_SCOPE, Severity.CRITICAL, rule.ruleId(),
                    "any -> any 全协议全端口放行：" + rule,
                    "删除该规则或收窄到必要网段/协议/端口", true));
        }
    }

    private static void checkExposure(Ruleset ruleset, FirewallRule rule, List<ExposureEntry> exposure,
                                      List<AuditFinding> findings) {
        if (rule.action() != RuleAction.ALLOW) {
            return;
        }
        Zone from = ruleset.zone(rule.fromZone()).orElse(null);
        boolean internetSrc = rule.src().isAny() || (from != null && from.internetFacing());
        if (!internetSrc) {
            return;
        }
        String proto = rule.protocol().name();
        String portLabel = rule.ports().toString();
        if (rule.ports().isAny()) {
            exposure.add(new ExposureEntry(rule.ruleId(), rule.fromZone(), rule.toZone(), proto,
                    "all-ports", "CRITICAL", true));
            findings.add(new AuditFinding(FindingKind.ADMIN_PORT_EXPOSED, Severity.CRITICAL, rule.ruleId(),
                    "互联网源放行全端口（tcp/udp any，推断暴露面，非实测可达）",
                    "收窄端口到具体服务，并确认源网段", true));
            return;
        }
        List<Integer> adminHits = new ArrayList<>();
        List<Integer> publicHits = new ArrayList<>();
        List<Integer> otherHits = new ArrayList<>();
        for (int p = rule.ports().from(); p <= rule.ports().to(); p++) {
            if (ADMIN_PORTS.contains(p)) {
                adminHits.add(p);
            } else if (PUBLIC_PORTS.contains(p)) {
                publicHits.add(p);
            } else {
                otherHits.add(p);
            }
        }
        if (!adminHits.isEmpty()) {
            exposure.add(new ExposureEntry(rule.ruleId(), rule.fromZone(), rule.toZone(), proto,
                    proto.toLowerCase() + "/" + rule.ports(), "CRITICAL", true));
            findings.add(new AuditFinding(FindingKind.ADMIN_PORT_EXPOSED, Severity.CRITICAL, rule.ruleId(),
                    "互联网可达管理/数据面端口 " + adminHits + "（推断暴露面，非实测可达）",
                    "管理端口只允许堡垒机/管理网段，数据面端口只允许应用网段", true));
        }
        if (!publicHits.isEmpty()) {
            exposure.add(new ExposureEntry(rule.ruleId(), rule.fromZone(), rule.toZone(), proto,
                    proto.toLowerCase() + "/" + publicHits, "INFO", true));
        }
        for (Integer other : otherHits) {
            exposure.add(new ExposureEntry(rule.ruleId(), rule.fromZone(), rule.toZone(), proto,
                    proto.toLowerCase() + "/" + other, "MEDIUM", true));
        }
        if (!otherHits.isEmpty()) {
            findings.add(new AuditFinding(FindingKind.OVERLY_BROAD_SOURCE, Severity.MEDIUM, rule.ruleId(),
                    "互联网源放行非公共服务端口 " + otherHits + "，且源为 "
                            + (rule.src().isAny() ? "any/0.0.0.0/0" : rule.src() + "（前缀 /" + rule.src().prefixLength() + "）"),
                    "确认该端口是否需要公网可达；需要则收窄源网段并前置 WAF/鉴权", true));
        } else if (!rule.src().isAny() && rule.src().prefixLength() <= 8 && !publicHits.isEmpty()) {
            findings.add(new AuditFinding(FindingKind.OVERLY_BROAD_SOURCE, Severity.MEDIUM, rule.ruleId(),
                    "公网服务放行源过宽：" + rule.src() + "（前缀 /" + rule.src().prefixLength() + "）",
                    "收窄源网段（如 CDN/WAF 出口段）", true));
        }
    }

    private static void checkLog(FirewallRule rule, List<AuditFinding> findings) {
        if (rule.action() == RuleAction.ALLOW && !rule.log()) {
            findings.add(new AuditFinding(FindingKind.NO_LOG_ON_ALLOW, Severity.MEDIUM, rule.ruleId(),
                    "放行规则未开启日志：" + rule,
                    "为放行规则补 LOG（或确认上层设备有等效审计）", false));
        }
    }

    private static void checkShadowing(List<FirewallRule> rules, int index, FirewallRule rule,
                                       List<AuditFinding> findings) {
        for (int j = index - 1; j >= 0; j--) {
            FirewallRule earlier = rules.get(j);
            if (!earlier.enabled() || !earlier.action().terminating()) {
                continue;
            }
            if (!covers(earlier, rule)) {
                continue;
            }
            if (earlier.action() == rule.action()) {
                findings.add(new AuditFinding(FindingKind.REDUNDANT_RULE, Severity.MEDIUM, rule.ruleId(),
                        "与前序规则 " + earlier.ruleId() + " 匹配范围相同/被包含且动作相同 ⇒ 冗余",
                        "删除冗余规则或合并", false));
            } else {
                findings.add(new AuditFinding(FindingKind.SHADOWED_RULE, Severity.HIGH, rule.ruleId(),
                        "被前序规则 " + earlier.ruleId() + "（" + earlier.action() + "）完全遮蔽 ⇒ 永不命中",
                        "调整规则顺序或收窄前序规则；否则删除该规则以免误以为已生效", false));
            }
            return;
        }
    }

    private static boolean covers(FirewallRule earlier, FirewallRule later) {
        if (!earlier.fromZone().equals(later.fromZone()) || !earlier.toZone().equals(later.toZone())) {
            return false;
        }
        if (!earlier.src().covers(later.src()) || !earlier.dst().covers(later.dst())) {
            return false;
        }
        if (!earlier.protocol().covers(later.protocol())) {
            return false;
        }
        return earlier.ports().contains(later.ports());
    }

    private static void checkSegmentation(FirewallRule rule, SegmentationPolicy seg, List<AuditFinding> findings) {
        if (rule.action() != RuleAction.ALLOW) {
            return;
        }
        for (SegmentationPolicy.Forbidden forbidden : seg.forbidden()) {
            if (forbidden.fromZone().equals(rule.fromZone()) && forbidden.toZone().equals(rule.toZone())
                    && forbidden.ports().intersects(rule.ports())) {
                findings.add(new AuditFinding(FindingKind.SEGMENTATION_VIOLATION, Severity.HIGH, rule.ruleId(),
                        "分段违规：" + rule.fromZone() + " -> " + rule.toZone() + " 被禁止（"
                                + forbidden.reason() + "），但规则 " + rule.ruleId() + " 放行 " + rule.ports(),
                        "删除该放行规则，或走最小权限白名单并更新分段策略（附变更审批）", true));
            }
        }
    }

    private static void checkDefaultPolicy(Ruleset ruleset, List<AuditFinding> findings) {
        if (ruleset.defaultPolicy() == DefaultPolicy.UNKNOWN) {
            findings.add(new AuditFinding(FindingKind.MISSING_DEFAULT_DENY, Severity.HIGH, null,
                    "规则表未声明缺省策略（defaultPolicy=UNKNOWN）⇒ 实际兜底行为未知，不假设 deny",
                    "在规则表末尾显式声明 default-deny，并在规则表元数据写明 defaultPolicy", true));
        } else if (ruleset.defaultPolicy() == DefaultPolicy.DECLARED_ALLOW) {
            findings.add(new AuditFinding(FindingKind.MISSING_DEFAULT_DENY, Severity.CRITICAL, null,
                    "缺省策略声明为允许（DECLARED_ALLOW）⇒ 未命中规则默认放行",
                    "改为 default-deny（显式拒绝未匹配流量）", true));
        }
    }

    private static void checkRequiredFlows(List<FirewallRule> rules, SegmentationPolicy seg,
                                           List<AuditFinding> findings) {
        for (SegmentationPolicy.RequiredFlow flow : seg.requiredFlows()) {
            boolean covered = false;
            for (FirewallRule rule : rules) {
                if (!rule.enabled() || rule.action() != RuleAction.ALLOW) {
                    continue;
                }
                if (rule.fromZone().equals(flow.fromZone()) && rule.toZone().equals(flow.toZone())
                        && rule.protocol().covers(flow.protocol())
                        && rule.ports().intersects(flow.ports())) {
                    covered = true;
                    break;
                }
            }
            if (!covered) {
                findings.add(new AuditFinding(FindingKind.REQUIRED_FLOW_MISSING, Severity.INFO, null,
                        "必需通路缺失：" + flow.fromZone() + " -> " + flow.toZone() + " "
                                + flow.protocol() + "/" + flow.ports() + "（配置缺口，不是安全漏洞）",
                        "确认业务是否需要该通路；需要则补最小权限放行规则", true));
            }
        }
    }

    /** 检查一段规则表里引用的区域 id 集合（测试辅助用）。 */
    static Set<String> zonesOf(Ruleset ruleset) {
        Set<String> ids = new LinkedHashSet<>();
        for (FirewallRule rule : ruleset.rules()) {
            ids.add(rule.fromZone());
            ids.add(rule.toZone());
        }
        return ids;
    }
}
