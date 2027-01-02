package com.zifang.z.security.network.core.domain;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PortRangeTest {

    @Test
    @DisplayName("端口范围解析：单端口、区间、any/*")
    void parseForms() {
        PortRange single = PortRange.parse("80");
        assertEquals(80, single.from());
        assertEquals(80, single.to());
        assertFalse(single.isAny());

        PortRange interval = PortRange.parse("8000-8080");
        assertEquals(8000, interval.from());
        assertEquals(8080, interval.to());

        assertTrue(PortRange.parse("any").isAny());
        assertTrue(PortRange.parse("*").isAny());
        assertEquals(PortRange.ANY, PortRange.parse("any"));
    }

    @Test
    @DisplayName("包含与相交按闭区间判定")
    void containsAndIntersects() {
        PortRange http = PortRange.parse("80");
        PortRange web = PortRange.parse("80-443");

        assertTrue(http.contains(80));
        assertFalse(http.contains(81));
        assertTrue(web.contains(http));
        assertFalse(http.contains(web));
        assertTrue(PortRange.ANY.contains(web));
        assertTrue(web.contains(443));
        assertFalse(PortRange.parse("8080-8090").intersects(web));
        assertTrue(PortRange.parse("443-8080").intersects(web));
        assertTrue(PortRange.parse("22-80").intersects(http));
        assertFalse(PortRange.parse("81-443").intersects(http));
    }

    @Test
    @DisplayName("非法端口范围抛 IllegalArgumentException")
    void invalidRangesThrow() {
        assertThrows(IllegalArgumentException.class, () -> PortRange.parse("90-80"));
        assertThrows(IllegalArgumentException.class, () -> PortRange.parse("70000"));
        assertThrows(IllegalArgumentException.class, () -> PortRange.parse("-1"));
        assertThrows(IllegalArgumentException.class, () -> PortRange.parse("abc"));
        assertEquals(PortRange.ANY, PortRange.parse(""));
        assertEquals(PortRange.ANY, PortRange.parse(null));
    }

    @Test
    @DisplayName("协议覆盖：ANY 覆盖一切，具体协议只覆盖自己")
    void protocolCoverage() {
        assertTrue(Protocol.ANY.covers(Protocol.TCP));
        assertTrue(Protocol.ANY.covers(Protocol.UDP));
        assertTrue(Protocol.ANY.covers(Protocol.ICMP));
        assertTrue(Protocol.TCP.covers(Protocol.TCP));
        assertFalse(Protocol.TCP.covers(Protocol.UDP));
        assertFalse(Protocol.ICMP.covers(Protocol.TCP));
        assertEquals(Protocol.UDP, Protocol.parse("udp"));
        assertEquals(Protocol.ANY, Protocol.parse(null));
        assertEquals(Protocol.ANY, Protocol.parse("any"));
        assertThrows(IllegalArgumentException.class, () -> Protocol.parse("SCTP"));
    }
}
