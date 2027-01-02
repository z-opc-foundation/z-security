package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.Sbom;
import com.zifang.z.security.supplychain.core.domain.SbomComponent;
import com.zifang.z.security.supplychain.core.domain.SbomCompleteness;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DependencyAnalyzerTest {

    private final DependencyAnalyzer analyzer = new DependencyAnalyzer();

    private static SbomComponent component(String name) {
        return new SbomComponent(name, "1.0.0", name, "g", "library",
                List.of("MIT"), "required", true, 1);
    }

    private static Sbom graph() {
        Map<String, List<String>> deps = new LinkedHashMap<>();
        deps.put("app", List.of("a", "b"));
        deps.put("a", List.of("c"));
        deps.put("b", List.of("c"));
        deps.put("c", List.of("d"));
        return new Sbom("S1", "svc:1.0.0",
                List.of(component("a"), component("b"), component("c"), component("d")),
                deps, "2026-12-15T00:00:00Z", "test", SbomCompleteness.COMPLETE);
    }

    @Test
    void transitiveDependenciesAreCollected() {
        assertEquals(java.util.Set.of("c", "d"), analyzer.transitiveDependencies(graph(), "a"));
    }

    @Test
    void blastRadiusFollowsReverseEdges() {
        // d 被 c ← a ← app 和 c ← b ← app 依赖
        assertEquals(java.util.Set.of("c", "a", "b", "app"), analyzer.blastRadius(graph(), "d"));
    }

    @Test
    void blastRadiusOfLeafIsEmpty() {
        assertTrue(analyzer.blastRadius(graph(), "app").isEmpty());
    }

    @Test
    void impactRankingPutsMostDependedOnFirst() {
        List<DependencyAnalyzer.Impact> ranking = analyzer.impactRanking(graph());
        assertEquals("d", ranking.get(0).component().name(), "被依赖最多的应在最前面");
        assertEquals(4, ranking.get(0).affectedCount());
    }

    @Test
    void cyclesDoNotHang() {
        Map<String, List<String>> deps = new LinkedHashMap<>();
        deps.put("x", List.of("y"));
        deps.put("y", List.of("x"));
        Sbom sbom = new Sbom("S1", "svc:1.0.0", List.of(component("x"), component("y")),
                deps, "2026-12-15T00:00:00Z", "test", SbomCompleteness.COMPLETE);
        assertEquals(java.util.Set.of("x"), analyzer.transitiveDependencies(sbom, "y"));
        assertEquals(java.util.Set.of("y"), analyzer.transitiveDependencies(sbom, "x"));
    }
}
