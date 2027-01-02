package com.zifang.z.security.response.core.rule;

import com.zifang.z.security.response.core.domain.Playbook;
import com.zifang.z.security.response.core.domain.ResponseAction;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PlaybookLoaderTest {

    @Test
    void builtinPlaybooksLoadAndAreQualified() {
        List<Playbook> playbooks = PlaybookLoader.loadBuiltin();

        assertTrue(playbooks.size() >= 2, "内置剧本条数不足: " + playbooks.size());
        for (Playbook playbook : playbooks) {
            assertTrue(!playbook.steps().isEmpty(), "剧本无动作: " + playbook.id());
            assertTrue(!playbook.references().isEmpty(), "剧本缺依据: " + playbook.id());
            for (ResponseAction action : playbook.steps()) {
                assertTrue(action.target() != null && !action.target().isBlank(), "动作缺对象: " + action.id());
            }
        }
    }

    @Test
    void playbookStepsKeepDeclaredOrder() {
        Playbook ransomware = PlaybookLoader.loadBuiltin().stream()
                .filter(playbook -> playbook.id().equals("PB-RANSOMWARE-001"))
                .findFirst()
                .orElseThrow();

        assertEquals("step-1", ransomware.steps().get(0).id());
        assertEquals("step-2", ransomware.steps().get(1).id());
        assertEquals("step-4", ransomware.steps().get(3).id());
        assertTrue(ransomware.steps().get(2).requireApproval(), "封禁动作应要求审批");
        assertTrue(ransomware.steps().get(1).reversible(), "隔离动作应可撤销");
    }
}
