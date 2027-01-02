package com.zifang.z.security.cloud.core.engine;

import com.zifang.z.security.cloud.core.domain.AuditEntry;
import com.zifang.util.core.lang.StringUtil;
import com.zifang.z.security.cloud.core.domain.CheckKind;
import com.zifang.z.security.cloud.core.domain.CheckStatus;
import com.zifang.z.security.cloud.core.domain.CloudResource;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;
import com.zifang.z.security.cloud.core.domain.ResourceType;
import com.zifang.z.security.cloud.core.domain.RuleAction;
import com.zifang.z.security.cloud.core.domain.SecurityGroup;
import com.zifang.z.security.cloud.core.domain.SecurityGroupRule;
import com.zifang.z.security.cloud.core.domain.Severity;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * CSPM 配置态势检查器（清单 13 条：owner 标签 / 对象存储 3 条 / 安全组 3 条 / Pod 6 条）。
 *
 * <p><b>三态语义</b>：明确满足 ⇒ PASS；明确违反 ⇒ FAIL（产出 finding）；<b>字段缺失/不可解析 ⇒ UNKNOWN</b>
 * （不判 PASS、不入通过率分母，单列 unknownItems）。
 *
 * <p><b>严重级别静态声明</b>（不派生自 CVSS）：
 * <ul>
 *   <li>存储桶公网 ACL / 未开 public access block ⇒ CRITICAL；未加密 ⇒ HIGH；未开日志 ⇒ MEDIUM；</li>
 *   <li>安全组 0.0.0.0/0 开放管理/数据端口（22/3389/3306/5432/6379/9200 等）⇒ CRITICAL；
 *       全端口开放 ⇒ CRITICAL；仅开放 80/443 ⇒ INFO 提示；其他非管理端口 ⇒ LOW；</li>
 *   <li>Pod privileged ⇒ CRITICAL；宿主命名空间 / allowPrivilegeEscalation / 以 root 运行 ⇒ HIGH；
 *       :latest 镜像 / 无资源 limits ⇒ MEDIUM；</li>
 *   <li>缺 owner 标签 ⇒ LOW。</li>
 * </ul>
 */
public final class CspmChecker {

    /** 管理/数据端口（0.0.0.0/0 开放即 CRITICAL）。 */
    public static final Set<Integer> ADMIN_PORTS = Set.of(
            22, 3389, 3306, 5432, 6379, 9200, 1433, 27017, 11211, 2375, 2376, 5984, 9042, 8500);
    /** 公网 Web 端口（按声明记 INFO 提示）。 */
    public static final Set<Integer> WEB_PORTS = Set.of(80, 443);

    public static final String ID_OWNER_TAG = "C-01";
    public static final String ID_BUCKET_PUBLIC = "C-02";
    public static final String ID_BUCKET_ENCRYPTION = "C-03";
    public static final String ID_BUCKET_LOGGING = "C-04";
    public static final String ID_SG_ADMIN_PORT = "C-05";
    public static final String ID_SG_ALL_PORTS = "C-06";
    public static final String ID_SG_OPEN_WORLD = "C-07";
    public static final String ID_POD_PRIVILEGED = "C-08";
    public static final String ID_POD_HOST_NS = "C-09";
    public static final String ID_POD_PRIV_ESC = "C-10";
    public static final String ID_POD_LATEST = "C-11";
    public static final String ID_POD_LIMITS = "C-12";
    public static final String ID_POD_ROOT = "C-13";

    /**
     * 执行全部配置检查。
     *
     * @param snapshot 快照
     * @return 审计条目（PASS/FAIL/UNKNOWN）
     */
    public List<AuditEntry> check(CloudSnapshot snapshot) {
        List<AuditEntry> out = new ArrayList<>();
        for (CloudResource r : snapshot.resources()) {
            checkOwnerTag(r, out);
            if (r.type() == ResourceType.STORAGE) {
                checkBucket(r, out);
            } else if (r.type() == ResourceType.NETWORK && isSecurityGroup(r)) {
                checkSecurityGroup(r, out);
            } else if (r.type() == ResourceType.POD) {
                checkPod(r, out);
            }
        }
        return out;
    }

    /** 是否安全组资源（attributes.kind=SECURITY_GROUP）。 */
    public static boolean isSecurityGroup(CloudResource r) {
        Object kind = r.attr("kind");
        return kind != null && "SECURITY_GROUP".equalsIgnoreCase(String.valueOf(kind).trim());
    }

    // ------------------------------------------------------------------ owner tag

    private void checkOwnerTag(CloudResource r, List<AuditEntry> out) {
        String owner = null;
        for (Map.Entry<String, String> e : r.tags().entrySet()) {
            if ("owner".equalsIgnoreCase(e.getKey().trim())) {
                owner = e.getValue();
            }
        }
        if (owner != null && !owner.isBlank()) {
            out.add(entry(ID_OWNER_TAG, CheckKind.MISSING_OWNER_TAG, Severity.LOW, r,
                    CheckStatus.PASS, "tags.owner=" + owner, "保持 owner 标签"));
        } else {
            out.add(entry(ID_OWNER_TAG, CheckKind.MISSING_OWNER_TAG, Severity.LOW, r,
                    CheckStatus.FAIL, "tags 缺少非空 owner 标签", "为该资源补充 owner 标签（责任团队）"));
        }
    }

    // ------------------------------------------------------------------ storage

    private void checkBucket(CloudResource r, List<AuditEntry> out) {
        Boolean publicAcl = CloudSpecParser.nullableBool(r.attr("publicAcl"));
        Boolean publicAccessBlock = CloudSpecParser.nullableBool(r.attr("publicAccessBlock"));
        Boolean encryption = CloudSpecParser.nullableBool(r.attr("encryption"));
        Boolean logEnabled = CloudSpecParser.nullableBool(r.attr("logEnabled"));

        // C-02 公网可读：publicAcl=true 或 publicAccessBlock=false ⇒ FAIL；任一字段缺失 ⇒ UNKNOWN
        if (Boolean.TRUE.equals(publicAcl) || Boolean.FALSE.equals(publicAccessBlock)) {
            out.add(entry(ID_BUCKET_PUBLIC, CheckKind.PUBLIC_STORAGE_BUCKET, Severity.CRITICAL, r,
                    CheckStatus.FAIL,
                    "publicAcl=" + publicAcl + ", publicAccessBlock=" + publicAccessBlock,
                    "关闭 public ACL 并开启 Block Public Access"));
        } else if (publicAcl == null || publicAccessBlock == null) {
            out.add(entry(ID_BUCKET_PUBLIC, CheckKind.PUBLIC_STORAGE_BUCKET, Severity.CRITICAL, r,
                    CheckStatus.UNKNOWN,
                    "publicAcl=" + publicAcl + ", publicAccessBlock=" + publicAccessBlock + "（字段缺失，不判合规）",
                    "在快照中补齐 publicAcl / publicAccessBlock 字段后复核"));
        } else {
            out.add(entry(ID_BUCKET_PUBLIC, CheckKind.PUBLIC_STORAGE_BUCKET, Severity.CRITICAL, r,
                    CheckStatus.PASS, "publicAcl=false, publicAccessBlock=true", "保持"));
        }

        // C-03 加密
        if (encryption == null) {
            out.add(entry(ID_BUCKET_ENCRYPTION, CheckKind.STORAGE_NO_ENCRYPTION, Severity.HIGH, r,
                    CheckStatus.UNKNOWN, "encryption 字段缺失，不判合规", "补齐 encryption 字段后复核"));
        } else if (!encryption) {
            out.add(entry(ID_BUCKET_ENCRYPTION, CheckKind.STORAGE_NO_ENCRYPTION, Severity.HIGH, r,
                    CheckStatus.FAIL, "encryption=false", "开启服务端加密（SSE）"));
        } else {
            out.add(entry(ID_BUCKET_ENCRYPTION, CheckKind.STORAGE_NO_ENCRYPTION, Severity.HIGH, r,
                    CheckStatus.PASS, "encryption=true", "保持"));
        }

        // C-04 访问日志
        if (logEnabled == null) {
            out.add(entry(ID_BUCKET_LOGGING, CheckKind.STORAGE_NO_LOGGING, Severity.MEDIUM, r,
                    CheckStatus.UNKNOWN, "logEnabled 字段缺失，不判合规", "补齐 logEnabled 字段后复核"));
        } else if (!logEnabled) {
            out.add(entry(ID_BUCKET_LOGGING, CheckKind.STORAGE_NO_LOGGING, Severity.MEDIUM, r,
                    CheckStatus.FAIL, "logEnabled=false", "开启访问日志"));
        } else {
            out.add(entry(ID_BUCKET_LOGGING, CheckKind.STORAGE_NO_LOGGING, Severity.MEDIUM, r,
                    CheckStatus.PASS, "logEnabled=true", "保持"));
        }
    }

    // ------------------------------------------------------------------ security group

    private void checkSecurityGroup(CloudResource r, List<AuditEntry> out) {
        if (!r.attributes().containsKey("ingress") || r.attributes().get("ingress") == null) {
            for (String[] spec : new String[][]{
                    {ID_SG_ADMIN_PORT, "SECURITY_GROUP_ADMIN_PORT_EXPOSED", "CRITICAL"},
                    {ID_SG_ALL_PORTS, "SECURITY_GROUP_ALL_PORTS_OPEN", "CRITICAL"},
                    {ID_SG_OPEN_WORLD, "SECURITY_GROUP_OPEN_TO_WORLD", "LOW"}}) {
                out.add(entry(spec[0], CheckKind.valueOf(spec[1]), Severity.valueOf(spec[2]), r,
                        CheckStatus.UNKNOWN, "ingress 字段缺失（未声明 ≠ 合规）", "补齐 ingress 规则后复核"));
            }
            return;
        }
        SecurityGroup sg = CloudSpecParser.parseSecurityGroup(r);
        List<SecurityGroupRule> world = sg.worldAllowIngress();

        // C-05 管理端口
        Set<Integer> adminExposed = new LinkedHashSet<>();
        boolean allPorts = false;
        boolean nonWebPortFound = false;
        boolean nonAdminFound = false;
        for (SecurityGroupRule rule : world) {
            if (rule.allPorts()) {
                allPorts = true;
                adminExposed.addAll(ADMIN_PORTS);
                nonAdminFound = true;
                nonWebPortFound = true;
            } else if (rule.portFrom() >= 0) {
                for (int p = rule.portFrom(); p <= rule.portTo(); p++) {
                    if (ADMIN_PORTS.contains(p)) {
                        adminExposed.add(p);
                    } else {
                        nonAdminFound = true;
                        if (!WEB_PORTS.contains(p)) {
                            nonWebPortFound = true;
                        }
                    }
                }
            }
        }
        if (!world.isEmpty() && !adminExposed.isEmpty()) {
            out.add(entry(ID_SG_ADMIN_PORT, CheckKind.SECURITY_GROUP_ADMIN_PORT_EXPOSED, Severity.CRITICAL, r,
                    CheckStatus.FAIL, "0.0.0.0/0 入站覆盖管理/数据端口: " + adminExposed,
                    "收敛管理端口来源 CIDR 或关闭公网入站"));
        } else if (world.isEmpty()) {
            out.add(entry(ID_SG_ADMIN_PORT, CheckKind.SECURITY_GROUP_ADMIN_PORT_EXPOSED, Severity.CRITICAL, r,
                    CheckStatus.PASS, "无 0.0.0.0/0 ALLOW 入站规则（未暴露管理端口）", "保持"));
        } else {
            out.add(entry(ID_SG_ADMIN_PORT, CheckKind.SECURITY_GROUP_ADMIN_PORT_EXPOSED, Severity.CRITICAL, r,
                    CheckStatus.PASS, "0.0.0.0/0 入站未覆盖管理/数据端口", "保持"));
        }

        // C-06 全端口
        if (allPorts) {
            out.add(entry(ID_SG_ALL_PORTS, CheckKind.SECURITY_GROUP_ALL_PORTS_OPEN, Severity.CRITICAL, r,
                    CheckStatus.FAIL, "0.0.0.0/0 入站规则覆盖全部端口（0-65535 或 -1）",
                    "按最小必要端口收敛入站规则"));
        } else {
            out.add(entry(ID_SG_ALL_PORTS, CheckKind.SECURITY_GROUP_ALL_PORTS_OPEN, Severity.CRITICAL, r,
                    CheckStatus.PASS, "无全端口入站规则", "保持"));
        }

        // C-07 公网开放（非管理端口）：80/443 ⇒ INFO；其他非管理端口 ⇒ LOW；无 0.0.0.0/0 ⇒ PASS
        if (world.isEmpty()) {
            out.add(entry(ID_SG_OPEN_WORLD, CheckKind.SECURITY_GROUP_OPEN_TO_WORLD, Severity.LOW, r,
                    CheckStatus.PASS, "无 0.0.0.0/0 ALLOW 入站规则", "保持"));
        } else if (nonWebPortFound) {
            out.add(entry(ID_SG_OPEN_WORLD, CheckKind.SECURITY_GROUP_OPEN_TO_WORLD, Severity.LOW, r,
                    CheckStatus.FAIL, "0.0.0.0/0 入站开放非管理端口（含 80/443 之外的端口或全端口）",
                    "收敛入站端口与来源网段"));
        } else if (nonAdminFound) {
            out.add(entry(ID_SG_OPEN_WORLD, CheckKind.SECURITY_GROUP_OPEN_TO_WORLD, Severity.INFO, r,
                    CheckStatus.FAIL, "0.0.0.0/0 入站仅开放公网 Web 端口 80/443（按声明为 INFO 提示）",
                    "保持仅 80/443；如需收敛可加 WAF/来源限制"));
        } else {
            out.add(entry(ID_SG_OPEN_WORLD, CheckKind.SECURITY_GROUP_OPEN_TO_WORLD, Severity.LOW, r,
                    CheckStatus.PASS, "0.0.0.0/0 入站仅覆盖管理端口（已由 C-05 单列）", "收敛管理端口来源"));
        }
    }

    // ------------------------------------------------------------------ pod

    private void checkPod(CloudResource r, List<AuditEntry> out) {
        // C-08 privileged
        Boolean privileged = nullableBool(r.attr("privileged"));
        if (privileged == null) {
            out.add(entry(ID_POD_PRIVILEGED, CheckKind.POD_PRIVILEGED, Severity.CRITICAL, r,
                    CheckStatus.UNKNOWN, "privileged 字段缺失，不判合规", "补齐 privileged 字段后复核"));
        } else if (privileged) {
            out.add(entry(ID_POD_PRIVILEGED, CheckKind.POD_PRIVILEGED, Severity.CRITICAL, r,
                    CheckStatus.FAIL, "privileged=true", "关闭特权模式（privileged: false）"));
        } else {
            out.add(entry(ID_POD_PRIVILEGED, CheckKind.POD_PRIVILEGED, Severity.CRITICAL, r,
                    CheckStatus.PASS, "privileged=false", "保持"));
        }

        // C-09 宿主命名空间：hostNetwork / hostPid / hostPath
        Boolean hostNetwork = nullableBool(r.attr("hostNetwork"));
        Boolean hostPid = nullableBool(r.attr("hostPid"));
        String hostPath = StringUtil.trim(StringUtil.toString(r.attr("hostPath")));
        boolean hostPathUsed = hostPath != null && !hostPath.isEmpty();
        if (Boolean.TRUE.equals(hostNetwork) || Boolean.TRUE.equals(hostPid) || hostPathUsed) {
            List<String> hits = new ArrayList<>();
            if (Boolean.TRUE.equals(hostNetwork)) {
                hits.add("hostNetwork=true");
            }
            if (Boolean.TRUE.equals(hostPid)) {
                hits.add("hostPid=true");
            }
            if (hostPathUsed) {
                hits.add("hostPath=" + hostPath);
            }
            out.add(entry(ID_POD_HOST_NS, CheckKind.POD_HOST_NAMESPACE, Severity.HIGH, r,
                    CheckStatus.FAIL, String.join(", ", hits), "移除 hostNetwork/hostPid/hostPath 宿主命名空间共享"));
        } else if (hostNetwork == null || hostPid == null) {
            out.add(entry(ID_POD_HOST_NS, CheckKind.POD_HOST_NAMESPACE, Severity.HIGH, r,
                    CheckStatus.UNKNOWN, "hostNetwork=" + hostNetwork + ", hostPid=" + hostPid + "（字段缺失，不判合规）",
                    "补齐 hostNetwork/hostPid 字段后复核"));
        } else {
            out.add(entry(ID_POD_HOST_NS, CheckKind.POD_HOST_NAMESPACE, Severity.HIGH, r,
                    CheckStatus.PASS, "hostNetwork=false, hostPid=false, 无 hostPath", "保持"));
        }

        // C-10 allowPrivilegeEscalation
        Boolean escalate = nullableBool(r.attr("allowPrivilegeEscalation"));
        if (escalate == null) {
            out.add(entry(ID_POD_PRIV_ESC, CheckKind.POD_PRIVILEGE_ESCALATION, Severity.HIGH, r,
                    CheckStatus.UNKNOWN, "allowPrivilegeEscalation 字段缺失，不判合规", "补齐 allowPrivilegeEscalation 字段后复核"));
        } else if (escalate) {
            out.add(entry(ID_POD_PRIV_ESC, CheckKind.POD_PRIVILEGE_ESCALATION, Severity.HIGH, r,
                    CheckStatus.FAIL, "allowPrivilegeEscalation=true", "设置 allowPrivilegeEscalation: false"));
        } else {
            out.add(entry(ID_POD_PRIV_ESC, CheckKind.POD_PRIVILEGE_ESCALATION, Severity.HIGH, r,
                    CheckStatus.PASS, "allowPrivilegeEscalation=false", "保持"));
        }

        // C-11 镜像标签
        String image = StringUtil.trim(StringUtil.toString(r.attr("image")));
        if (image == null || image.isEmpty()) {
            out.add(entry(ID_POD_LATEST, CheckKind.POD_LATEST_TAG, Severity.MEDIUM, r,
                    CheckStatus.UNKNOWN, "image 字段缺失，不判合规", "补齐 image 字段后复核"));
        } else {
            String tag = tagOf(image);
            if (tag == null || "latest".equalsIgnoreCase(tag)) {
                out.add(entry(ID_POD_LATEST, CheckKind.POD_LATEST_TAG, Severity.MEDIUM, r,
                        CheckStatus.FAIL, "image=" + image + "（" + (tag == null ? "无 tag" : "tag=latest") + "）",
                        "固定不可变 tag 或 digest（禁止 :latest）"));
            } else {
                out.add(entry(ID_POD_LATEST, CheckKind.POD_LATEST_TAG, Severity.MEDIUM, r,
                        CheckStatus.PASS, "image=" + image + "（tag=" + tag + "）", "保持"));
            }
        }

        // C-12 资源 limits：字段缺失 ⇒ UNKNOWN；声明了但为空/未设置（null 或空对象）⇒ FAIL
        boolean limitsDeclared = r.attributes().containsKey("resourceLimits");
        Object limitsNode = r.attr("resourceLimits");
        if (!limitsDeclared) {
            out.add(entry(ID_POD_LIMITS, CheckKind.POD_NO_RESOURCE_LIMITS, Severity.MEDIUM, r,
                    CheckStatus.UNKNOWN, "resourceLimits 字段缺失，不判合规", "补齐 resourceLimits 字段后复核"));
        } else if (limitsNode instanceof Map<?, ?> lm && !lm.isEmpty()) {
            out.add(entry(ID_POD_LIMITS, CheckKind.POD_NO_RESOURCE_LIMITS, Severity.MEDIUM, r,
                    CheckStatus.PASS, "resourceLimits=" + lm, "保持"));
        } else {
            out.add(entry(ID_POD_LIMITS, CheckKind.POD_NO_RESOURCE_LIMITS, Severity.MEDIUM, r,
                    CheckStatus.FAIL, "resourceLimits 未设置", "为容器设置 CPU/内存 limits"));
        }

        // C-13 runAsNonRoot
        Boolean nonRoot = nullableBool(r.attr("runAsNonRoot"));
        if (nonRoot == null) {
            out.add(entry(ID_POD_ROOT, CheckKind.POD_RUN_AS_ROOT, Severity.HIGH, r,
                    CheckStatus.UNKNOWN, "runAsNonRoot 字段缺失，不判合规", "补齐 runAsNonRoot 字段后复核"));
        } else if (!nonRoot) {
            out.add(entry(ID_POD_ROOT, CheckKind.POD_RUN_AS_ROOT, Severity.HIGH, r,
                    CheckStatus.FAIL, "runAsNonRoot=false", "设置 runAsNonRoot: true 并指定非 root UID"));
        } else {
            out.add(entry(ID_POD_ROOT, CheckKind.POD_RUN_AS_ROOT, Severity.HIGH, r,
                    CheckStatus.PASS, "runAsNonRoot=true", "保持"));
        }
    }

    /** 取镜像 tag（最后一段路径里 ':' 之后；无 ':' 或无 tag ⇒ null）。 */
    static String tagOf(String image) {
        int slash = image.lastIndexOf('/');
        int colon = image.lastIndexOf(':');
        if (colon <= slash) {
            return null;
        }
        String tag = image.substring(colon + 1).trim();
        return tag.isEmpty() ? null : tag;
    }

    private static Boolean nullableBool(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Boolean b) {
            return b;
        }
        String s = String.valueOf(value).trim().toLowerCase(Locale.ROOT);
        if ("true".equals(s)) {
            return Boolean.TRUE;
        }
        if ("false".equals(s)) {
            return Boolean.FALSE;
        }
        return null;
    }

    private static AuditEntry entry(String checkId, CheckKind kind, Severity severity, CloudResource r,
                                    CheckStatus status, String evidence, String remediation) {
        return new AuditEntry(checkId, kind, severity, r.id(), r.type().name(), status, evidence, remediation, true);
    }

    /** 供测试 / 报告复用：某资源在某 checkId 下的条目。 */
    public static AuditEntry find(List<AuditEntry> entries, String resourceId, String checkId) {
        return entries.stream()
                .filter(e -> resourceId.equals(e.resourceId()) && checkId.equals(e.checkId()))
                .findFirst().orElse(null);
    }

    /** 供测试：某资源是否被某 checkId 判为 FAIL。 */
    public static boolean failed(List<AuditEntry> entries, String resourceId, String checkId) {
        AuditEntry e = find(entries, resourceId, checkId);
        return e != null && e.status() == CheckStatus.FAIL;
    }

    /** 判断某规则动作字符串是否被支持（供 CIEM 共用）。 */
    static boolean isWorldRule(SecurityGroupRule rule) {
        return rule.direction() == com.zifang.z.security.cloud.core.domain.Direction.INGRESS
                && rule.action() == RuleAction.ALLOW
                && rule.openToWorld();
    }
}
