package com.zifang.z.security.baseline.core.expectation;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExpectationTest {

    @Test
    void equalsIgnoresCaseAndSurroundingSpace() {
        Expectation expectation = Expectation.parse("equals:yes");
        assertTrue(expectation.matches("YES"));
        assertTrue(expectation.matches("  yes  "));
        assertFalse(expectation.matches("no"));
    }

    @Test
    void notEqualsMatchesEmptyValue() {
        Expectation expectation = Expectation.parse("notEquals:yes");
        assertTrue(expectation.matches(""));
        assertTrue(expectation.matches(null));
        assertFalse(expectation.matches("yes"));
    }

    @Test
    void containsMatchesAnyLine() {
        Expectation expectation = Expectation.parse("contains:enabled");
        assertTrue(expectation.matches("System Integrity Protection status: enabled."));
        assertTrue(expectation.matches("first line\nstatus: enabled"));
        assertFalse(expectation.matches("status: disabled."));
    }

    @Test
    void notContainsRejectsWhenKeywordPresent() {
        Expectation expectation = Expectation.parse("notContains:EMPTY_ROOT_PASSWORD");
        assertTrue(expectation.matches(""));
        assertFalse(expectation.matches("EMPTY_ROOT_PASSWORD"));
    }

    @Test
    void anyOfAcceptsOneCandidate() {
        Expectation expectation = Expectation.parse("anyOf:active|inactive");
        assertTrue(expectation.matches("active"));
        assertFalse(expectation.matches("failed"));
    }

    @Test
    void maxAndMinCompareNumerically() {
        assertTrue(Expectation.parse("max:3").matches("3"));
        assertFalse(Expectation.parse("max:3").matches("4"));
        assertTrue(Expectation.parse("min:1").matches("1"));
        assertFalse(Expectation.parse("min:1").matches("0"));
    }

    @Test
    void presentAndAbsentMapToEmptyAndNonEmpty() {
        assertTrue(Expectation.parse("present").matches("present"));
        assertFalse(Expectation.parse("present").matches(""));
        assertTrue(Expectation.parse("absent").matches(""));
        assertFalse(Expectation.parse("absent").matches("present"));
    }

    @Test
    void blankSpecFallsBackToPresent() {
        assertTrue(Expectation.parse("  ").matches("something"));
        assertFalse(Expectation.parse(null).matches(""));
    }

    @Test
    void unknownOperatorIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> Expectation.parse("wat:value"));
    }

    @Test
    void nonNumericValueForNumericOperatorIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> Expectation.parse("max:3").matches("abc"));
    }
}
