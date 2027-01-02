package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.Sbom;
import com.zifang.z.security.supplychain.core.domain.SbomComponent;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 依赖影响面分析 —— 「一个组件被投毒，会波及多少东西」。
 *
 * <p>用 CycloneDX 的 {@code dependencies} 段建图，做两件事：
 * <ul>
 *   <li>**正向**：某组件传递依赖了谁（它自己带进来了什么）；</li>
 *   <li>**反向**：谁传递依赖了它（它出问题会波及谁）。</li>
 * </ul>
 *
 * <p>反向依赖数就是**影响面**——它是「先修哪个」的排序依据：
 * 影响面大的先修。
 */
public final class DependencyAnalyzer {

    /**
     * 某组件传递依赖的全部组件名。
     *
     * @param sbom     清单
     * @param ref      组件 ref（purl）
     * @return 传递依赖的组件名集合
     */
    public Set<String> transitiveDependencies(Sbom sbom, String ref) {
        Set<String> visited = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(ref);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            for (String child : sbom.dependencies().getOrDefault(current, List.of())) {
                if (visited.add(child)) {
                    queue.add(child);
                }
            }
        }
        visited.remove(ref);
        return visited;
    }

    /**
     * 谁传递依赖了它 —— 影响面。
     *
     * @param sbom 清单
     * @param ref  组件 ref（purl）
     * @return 受影响组件名集合
     */
    public Set<String> blastRadius(Sbom sbom, String ref) {
        Map2 reverse = new Map2(sbom);
        Set<String> visited = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(ref);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            for (String dependent : reverse.dependentsOf(current)) {
                if (visited.add(dependent)) {
                    queue.add(dependent);
                }
            }
        }
        visited.remove(ref);
        return visited;
    }

    /**
     * 列出清单里所有组件及其影响面大小（按影响面降序）。
     *
     * @param sbom 清单
     * @return 影响面排序（组件名 → 受影响组件数）
     */
    public List<Impact> impactRanking(Sbom sbom) {
        List<Impact> out = new ArrayList<>();
        for (SbomComponent component : sbom.components()) {
            String ref = component.purl() == null ? component.name() : component.purl();
            out.add(new Impact(component, blastRadius(sbom, ref).size()));
        }
        out.sort((a, b) -> {
            int c = Integer.compare(b.affectedCount(), a.affectedCount());
            return c != 0 ? c : a.component().name().compareTo(b.component().name());
        });
        return out;
    }

    /** 组件的影响面。 */
    public record Impact(SbomComponent component, int affectedCount) {
    }

    /** 反向依赖索引。 */
    private static final class Map2 {
        private final java.util.Map<String, List<String>> reverse = new java.util.LinkedHashMap<>();

        Map2(Sbom sbom) {
            sbom.dependencies().forEach((parent, children) -> {
                for (String child : children) {
                    reverse.computeIfAbsent(child, k -> new ArrayList<>()).add(parent);
                }
            });
        }

        List<String> dependentsOf(String ref) {
            return reverse.getOrDefault(ref, List.of());
        }
    }
}
