package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.AttackTechnique;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackCatalogTest {

    @Test
    void builtinCatalogLoads() {
        AttackCatalog catalog = AttackCatalog.builtin();
        assertTrue(catalog.size() >= 10, "内置目录条目偏少：" + catalog.size());
        assertTrue(catalog.get("T1059").isPresent());
    }

    @Test
    void lookupIsCaseInsensitive() {
        AttackCatalog catalog = AttackCatalog.builtin();
        AttackTechnique technique = catalog.get("t1059").orElseThrow();
        assertEquals("Command and Scripting Interpreter", technique.name());
        assertTrue(technique.tactics().contains("Execution"));
        assertTrue(technique.dataSources().contains("PROCESS"));
    }

    @Test
    void byTacticAndDataSourceFilter() {
        AttackCatalog catalog = AttackCatalog.builtin();
        List<AttackTechnique> persistence = catalog.byTactic("Persistence");
        assertFalse(persistence.isEmpty());
        assertTrue(catalog.byTactic("NoSuchTactic").isEmpty());
        assertFalse(catalog.byDataSource("NETWORK").isEmpty());
        assertTrue(catalog.byDataSource(null).isEmpty());
    }
}
