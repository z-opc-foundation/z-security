package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.EndpointEvent;
import com.zifang.z.security.threatintel.core.domain.Ioc;
import com.zifang.z.security.threatintel.core.domain.IocMatch;
import com.zifang.z.security.threatintel.core.domain.IocType;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * 指标匹配 —— 把事件里的值与指标库比对。
 *
 * <p>比对口径：
 * <ul>
 *   <li>IP：精确匹配，或落在指标给的 CIDR 段内（{@code 203.0.113.0/24}）；</li>
 *   <li>域名：精确匹配或为该域的子域（{@code a.evil.com} 命中 {@code evil.com}）；</li>
 *   <li>摘要 / URL / CVE / 邮箱：精确或包含匹配（大小写不敏感）。</li>
 * </ul>
 *
 * <p>匹配只报「事实命中」，不定性、不处置——定性归检测仓，处置归响应仓。
 */
public final class MatchEngine {

    private final IocLibrary library;

    public MatchEngine(IocLibrary library) {
        this.library = library;
    }

    /**
     * 对一批事件做指标匹配。
     *
     * @param events 事件
     * @return 命中列表
     */
    public List<IocMatch> match(List<EndpointEvent> events) {
        List<IocMatch> matches = new ArrayList<>();
        for (EndpointEvent event : events) {
            List<String> candidates = candidatesOf(event);
            for (Ioc ioc : library.all()) {
                for (String candidate : candidates) {
                    if (hits(ioc, candidate)) {
                        matches.add(new IocMatch(ioc.id(), ioc.type(), ioc.value(), candidate,
                                event.eventId(), ioc.confidence(), Instant.ofEpochMilli(event.timestamp())));
                        break;
                    }
                }
            }
        }
        return matches;
    }

    /** 事件里可被比对的值：客体、主体、属性值。 */
    static List<String> candidatesOf(EndpointEvent event) {
        List<String> candidates = new ArrayList<>();
        if (event.object() != null) {
            candidates.add(event.object());
        }
        if (event.subject() != null) {
            candidates.add(event.subject());
        }
        event.attributes().values().forEach(candidates::add);
        return candidates;
    }

    private static boolean hits(Ioc ioc, String candidate) {
        if (candidate == null || candidate.isBlank()) {
            return false;
        }
        String value = ioc.value();
        String lowerCandidate = candidate.toLowerCase(Locale.ROOT);
        String lowerValue = value.toLowerCase(Locale.ROOT);
        return switch (ioc.type()) {
            case IP -> lowerValue.contains("/")
                    ? inCidr(candidate, value)
                    : lowerCandidate.equals(lowerValue);
            case DOMAIN -> lowerCandidate.equals(lowerValue) || lowerCandidate.endsWith("." + lowerValue);
            case URL, HASH_SHA256, CVE, EMAIL -> lowerCandidate.contains(lowerValue);
        };
    }

    /** IPv4 CIDR 判定。 */
    static boolean inCidr(String candidate, String cidr) {
        String[] parts = cidr.split("/");
        if (parts.length != 2) {
            return false;
        }
        try {
            int prefix = Integer.parseInt(parts[1].trim());
            if (prefix < 0 || prefix > 32) {
                return false;
            }
            long address = toLong(parts[0].trim());
            long mask = prefix == 0 ? 0xFFFFFFFFL : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
            long target = toLong(candidate.trim());
            return (address & mask) == (target & mask);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static long toLong(String ipv4) {
        String[] octets = ipv4.split("\\.");
        if (octets.length != 4) {
            throw new IllegalArgumentException("非法 IPv4：" + ipv4);
        }
        long result = 0;
        for (String octet : octets) {
            result = (result << 8) | (Integer.parseInt(octet) & 0xFFL);
        }
        return result;
    }

    /** 指标库（供宿主替换实现时保持可读性）。 */
    public IocLibrary library() {
        return library;
    }

    /** 指标类型（供上层遍历用）。 */
    public static List<IocType> types() {
        return List.of(IocType.values());
    }
}
