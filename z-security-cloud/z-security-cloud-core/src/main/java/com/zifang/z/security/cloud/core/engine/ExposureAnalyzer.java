package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.CloudResource;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;
import com.zifang.z.security.cloud.core.domain.ExposurePath;
import com.zifang.z.security.cloud.core.domain.ResourceType;
import com.zifang.z.security.cloud.core.domain.SecurityGroup;
import com.zifang.z.security.cloud.core.domain.SecurityGroupRule;
import com.zifang.z.security.cloud.core.domain.Severity;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 公网暴露 / 攻击路径推演器 —— 只基于快照中的安全组规则 + 资源挂载关系 + IAM 角色风险推导
 * 「公网 → 管理端口 → 资源（→ 高危角色）」路径，**不执行、不探测可达性**，全部 {@code inferred=true}。
 *
 * <p>挂载关系两种写法都支持：
 * <ul>
 *   <li>安全组 attributes.attachedTo: [资源 id...]；</li>
 *   <li>目标资源 attributes.securityGroups: [安全组 id...]。</li>
 * </ul>
 * 没有任何挂载关系记录的安全组只产出「安全组本身对公网开放」的路径（targetResourceId = 安全组 id）。
 *
 * <p>暴露层级（规则静态声明）：
 * <ul>
 *   <li>0.0.0.0/0 覆盖管理/数据端口或全端口 ⇒ CRITICAL；</li>
 *   <li>0.0.0.0/0 覆盖其他非 Web 端口 ⇒ LOW；仅 80/443 ⇒ INFO；</li>
 *   <li>若目标资源挂载了高危 IAM 角色（信任域 * / 管理员通配 / 过宽策略），延伸一条
 *       {@code privilege-escalation} 路径（至少 HIGH）。</li>
 * </ul>
 */
public final class ExposureAnalyzer {

    /**
     * 推导暴露路径。
     *
     * @param snapshot     快照
     * @param riskyRoleIds 高危角色 id（来自 CIEM；可空）
     * @return 暴露路径（按 riskScore 降序、target 升序）
     */
    public List<ExposurePath> analyze(CloudSnapshot snapshot, Set<String> riskyRoleIds) {
        Set<String> risky = riskyRoleIds == null ? Set.of() : riskyRoleIds;
        Map<String, CloudResource> byId = new LinkedHashMap<>();
        for (CloudResource r : snapshot.resources()) {
            byId.put(r.id(), r);
        }
        // 目标资源 → 安全组 的反向挂载表
        Map<String, Set<String>> resourceSgs = new LinkedHashMap<>();
        for (CloudResource r : snapshot.resources()) {
            Object sgs = r.attr("securityGroups");
            if (sgs instanceof List<?> list) {
                Set<String> set = resourceSgs.computeIfAbsent(r.id(), k -> new LinkedHashSet<>());
                for (Object s : list) {
                    if (s != null) {
                        set.add(String.valueOf(s).trim());
                    }
                }
            }
        }

        List<ExposurePath> paths = new ArrayList<>();
        Set<String> dedupe = new LinkedHashSet<>();

        for (CloudResource r : snapshot.resources()) {
            if (r.type() != ResourceType.NETWORK || !CspmChecker.isSecurityGroup(r)) {
                continue;
            }
            if (!r.attributes().containsKey("ingress") || r.attributes().get("ingress") == null) {
                continue; // 缺 ingress ⇒ 无法判定暴露（已在 CSPM 记 UNKNOWN），不在此臆造路径
            }
            SecurityGroup sg = CloudSpecParser.parseSecurityGroup(r);
            List<SecurityGroupRule> world = sg.worldAllowIngress();
            if (world.isEmpty()) {
                continue;
            }
            List<String> targets = new ArrayList<>();
            Object attached = r.attr("attachedTo");
            if (attached instanceof List<?> list) {
                for (Object t : list) {
                    if (t != null && !String.valueOf(t).isBlank()) {
                        targets.add(String.valueOf(t).trim());
                    }
                }
            }
            for (Map.Entry<String, Set<String>> e : resourceSgs.entrySet()) {
                if (e.getValue().contains(r.id()) && !targets.contains(e.getKey())) {
                    targets.add(e.getKey());
                }
            }
            if (targets.isEmpty()) {
                targets.add(r.id());
            }
            for (String target : targets) {
                CloudResource targetRes = byId.get(target);
                String targetType = targetRes == null ? "UNKNOWN" : targetRes.type().name();
                List<String> ports = new ArrayList<>();
                Severity sev = Severity.INFO;
                StringBuilder ruleDesc = new StringBuilder();
                for (SecurityGroupRule rule : world) {
                    String p = rule.allPorts() ? "ALL" : (rule.portFrom() == rule.portTo()
                            ? String.valueOf(rule.portFrom()) : rule.portFrom() + "-" + rule.portTo());
                    String tag = rule.protocol() + "/" + p;
                    if (!ports.contains(tag)) {
                        ports.add(tag);
                    }
                    Severity ruleSev = severityOf(rule);
                    if (ruleSev.weight() > sev.weight()) {
                        sev = ruleSev;
                    }
                    if (ruleDesc.length() > 0) {
                        ruleDesc.append(" + ");
                    }
                    ruleDesc.append(r.id()).append(":").append(tag)
                            .append("(0.0.0.0/0 ALLOW)");
                }
                List<String> hops = new ArrayList<>();
                hops.add("internet");
                hops.add("sg:" + r.id() + " [" + ruleDesc + "]");
                hops.add(target + " (" + targetType + ")");
                String key = "exposure|" + r.id() + "|" + target;
                if (dedupe.add(key)) {
                    paths.add(new ExposurePath("internet", target,
                            hops, sev, sev.weight() * 10 + 10, ports, "internet-exposure", true));
                }

                // 延伸到高危角色（公网可达资源挂载了高危 IAM 角色 ⇒ 提权路径）
                if (targetRes != null) {
                    String roleId = roleOf(targetRes);
                    if (roleId != null && risky.contains(roleId)) {
                        List<String> escHops = new ArrayList<>(hops);
                        escHops.add("iam:" + roleId + " (高危角色：信任域 * / 管理员通配 / 过宽策略)");
                        Severity escSev = sev.weight() >= Severity.HIGH.weight() ? sev : Severity.HIGH;
                        String escKey = "escalation|" + r.id() + "|" + target + "|" + roleId;
                        if (dedupe.add(escKey)) {
                            paths.add(new ExposurePath("internet", target,
                                    escHops, escSev, escSev.weight() * 10 + 20, ports, "privilege-escalation", true));
                        }
                    }
                }
            }
        }
        paths.sort(Comparator.comparingInt(ExposurePath::riskScore).reversed()
                .thenComparing(ExposurePath::targetResourceId)
                .thenComparing(ExposurePath::kind));
        return paths;
    }

    /** 单条规则的暴露级别（规则静态声明）。 */
    static Severity severityOf(SecurityGroupRule rule) {
        if (rule.allPorts()) {
            return Severity.CRITICAL;
        }
        if (rule.portFrom() < 0) {
            return Severity.INFO;
        }
        boolean admin = false;
        boolean webOnly = true;
        boolean nonAdmin = false;
        for (int p = rule.portFrom(); p <= rule.portTo(); p++) {
            if (CspmChecker.ADMIN_PORTS.contains(p)) {
                admin = true;
            } else {
                nonAdmin = true;
                if (!CspmChecker.WEB_PORTS.contains(p)) {
                    webOnly = false;
                }
            }
        }
        if (admin) {
            return Severity.CRITICAL;
        }
        if (nonAdmin && webOnly) {
            return Severity.INFO;
        }
        return Severity.LOW;
    }

    /** 目标资源挂载的 IAM 角色 id（attributes.roleId 或 instanceProfile）。 */
    private static String roleOf(CloudResource r) {
        Object v = r.attr("roleId");
        if (v == null) {
            v = r.attr("instanceProfile");
        }
        if (v == null) {
            return null;
        }
        String s = String.valueOf(v).trim();
        return s.isEmpty() ? null : s;
    }
}
