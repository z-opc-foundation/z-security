package com.zifang.z.security.detect.core.engine;

import com.zifang.z.security.detect.core.domain.Condition;
import com.zifang.z.security.detect.core.domain.EndpointEvent;
import com.zifang.z.security.detect.core.domain.EventCategory;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConditionEvaluatorTest {

    private static EndpointEvent event() {
        return new EndpointEvent("e-1", "dev-1", 1000L, EventCategory.NETWORK, "LISTEN", "nginx",
                "*:8080", "SUCCESS", Map.of("port", "8080", "process", "nginx"));
    }

    @Test
    void equalsMatchesEventFields() {
        assertTrue(ConditionEvaluator.matches(Condition.equals("action", "LISTEN"), event()));
        assertTrue(ConditionEvaluator.matches(Condition.equals("category", "NETWORK"), event()));
        assertFalse(ConditionEvaluator.matches(Condition.equals("action", "CONNECT"), event()));
    }

    @Test
    void attributesAreAddressableWithPrefix() {
        assertTrue(ConditionEvaluator.matches(Condition.equals("attributes.port", "8080"), event()));
        assertFalse(ConditionEvaluator.matches(Condition.equals("attributes.port", "22"), event()));
    }

    @Test
    void containsIsCaseInsensitive() {
        assertTrue(ConditionEvaluator.matches(new Condition("object", Condition.Operator.CONTAINS, "8080"), event()));
        assertTrue(ConditionEvaluator.matches(new Condition("subject", Condition.Operator.CONTAINS, "NGIN"), event()));
    }

    @Test
    void regexMatchesPortSets() {
        Condition condition = new Condition("attributes.port", Condition.Operator.REGEX, "^(22|8080)$");
        assertTrue(ConditionEvaluator.matches(condition, event()));
    }

    @Test
    void missingFieldNeverMatchesPositiveConditions() {
        Condition missing = Condition.equals("attributes.absent", "x");
        assertFalse(ConditionEvaluator.matches(missing, event()));
        assertFalse(ConditionEvaluator.matches(new Condition("attributes.absent", Condition.Operator.EXISTS, ""), event()));
    }

    @Test
    void brokenRegexDoesNotThrow() {
        Condition broken = new Condition("object", Condition.Operator.REGEX, "[unclosed");
        assertFalse(ConditionEvaluator.matches(broken, event()));
    }
}
