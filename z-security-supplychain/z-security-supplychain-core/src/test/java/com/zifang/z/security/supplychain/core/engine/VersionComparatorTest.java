package com.zifang.z.security.supplychain.core.engine;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VersionComparatorTest {

    @Test
    void numericSegmentsComparedNumerically() {
        assertTrue(VersionComparator.compare("2.15.1", "2.15.3") < 0);
        assertTrue(VersionComparator.compare("2.15.3", "2.15.1") > 0);
        assertEquals(0, VersionComparator.compare("2.15.1", "2.15.1"));
        assertTrue(VersionComparator.compare("1.10", "1.9") > 0, "10 应大于 9，不是字典序");
    }

    @Test
    void prereleaseIsLowerThanRelease() {
        assertTrue(VersionComparator.compare("1.0-rc1", "1.0") < 0);
        assertTrue(VersionComparator.compare("1.0", "1.0-rc1") > 0);
    }

    @Test
    void trailingZeroIsEqual() {
        assertEquals(0, VersionComparator.compare("1.0", "1"));
        assertEquals(0, VersionComparator.compare("2.15.0", "2.15"));
    }

    @Test
    void nonVersionStringsAreUndetermined() {
        assertEquals(VersionComparator.UNDETERMINED, VersionComparator.compare("latest", "1.0.0"));
        assertEquals(VersionComparator.UNDETERMINED, VersionComparator.compare("SNAPSHOT", "1.0.0"));
        assertEquals(VersionComparator.UNDETERMINED, VersionComparator.compare("1.0.0", "RELEASE"));
        assertEquals(VersionComparator.UNDETERMINED, VersionComparator.compare(null, "1.0.0"));
    }

    @Test
    void withinRangeRespectsIntroducedAndFixed() {
        assertEquals(1, VersionComparator.withinRange("2.15.1", "2.0.0", "2.15.3", null));
        assertEquals(0, VersionComparator.withinRange("2.15.3", "2.0.0", "2.15.3", null), "fixed 是不含的");
        assertEquals(0, VersionComparator.withinRange("1.9.0", "2.0.0", "2.15.3", null));
        assertEquals(1, VersionComparator.withinRange("2.0.0", "2.0.0", "2.15.3", null), "introduced 是含的");
    }

    @Test
    void withinRangeRespectsLastAffected() {
        assertEquals(1, VersionComparator.withinRange("6.0.2", "6.0.0", "6.0.3", "6.0.2"));
        assertEquals(0, VersionComparator.withinRange("6.0.4", "6.0.0", "6.0.3", "6.0.2"));
    }

    @Test
    void withinRangeIsUndeterminedWhenVersionUnparseable() {
        assertEquals(VersionComparator.UNDETERMINED,
                VersionComparator.withinRange("latest", "1.0.0", "2.0.0", null));
    }

    @Test
    void noUpperBoundMeansEverythingAboveIntroduced() {
        assertEquals(1, VersionComparator.withinRange("9.9.9", "1.0.0", null, null));
    }
}
