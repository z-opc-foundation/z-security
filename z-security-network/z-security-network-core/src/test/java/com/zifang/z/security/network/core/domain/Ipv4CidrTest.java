package com.zifang.z.security.network.core.domain;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Ipv4CidrTest {

    @Test
    @DisplayName("/0 覆盖一切，且不等于任何更窄前缀")
    void zeroPrefixCoversEverything() {
        Ipv4Cidr any = Ipv4Cidr.parse("0.0.0.0/0");

        assertTrue(any.isAny());
        assertEquals(Ipv4Cidr.ANY, any);
        assertTrue(any.containsAddress("0.0.0.0"));
        assertTrue(any.containsAddress("255.255.255.255"));
        assertTrue(any.contains(Ipv4Cidr.parse("10.0.0.0/8")));
        assertTrue(any.contains(Ipv4Cidr.parse("255.255.255.255/32")));
        assertFalse(Ipv4Cidr.parse("10.0.0.0/8").contains(any));
        assertFalse(Ipv4Cidr.parse("10.0.0.0/8").isAny());
    }

    @Test
    @DisplayName("/32 精确匹配单个地址，不误伤邻居")
    void hostPrefixMatchesSingleAddress() {
        Ipv4Cidr host = Ipv4Cidr.parse("10.0.0.1/32");

        assertTrue(host.containsAddress("10.0.0.1"));
        assertFalse(host.containsAddress("10.0.0.0"));
        assertFalse(host.containsAddress("10.0.0.2"));
        assertFalse(host.contains(Ipv4Cidr.parse("10.0.0.0/31")));
        assertFalse(host.contains(Ipv4Cidr.parse("10.0.0.1/31")));
        assertTrue(Ipv4Cidr.parse("10.0.0.0/31").contains(host));
    }

    @Test
    @DisplayName("命中与不命中只差最后一位：/24、/31 边界")
    void boundaryAddresses() {
        Ipv4Cidr slash24 = Ipv4Cidr.parse("10.10.0.0/24");
        assertTrue(slash24.containsAddress("10.10.0.0"));
        assertTrue(slash24.containsAddress("10.10.0.255"));
        assertFalse(slash24.containsAddress("10.10.1.0"));
        assertFalse(slash24.containsAddress("10.9.255.255"));

        Ipv4Cidr slash31 = Ipv4Cidr.parse("192.168.1.0/31");
        assertTrue(slash31.containsAddress("192.168.1.0"));
        assertTrue(slash31.containsAddress("192.168.1.1"));
        assertFalse(slash31.containsAddress("192.168.1.2"));

        Ipv4Cidr last = Ipv4Cidr.parse("255.255.255.255/32");
        assertTrue(last.containsAddress("255.255.255.255"));
        assertFalse(last.containsAddress("255.255.255.254"));
    }

    @Test
    @DisplayName("无类前缀位掩码正确：/8、/16、/25 不因有符号移位出错")
    void prefixMaskArithmetic() {
        Ipv4Cidr slash8 = Ipv4Cidr.parse("10.0.0.0/8");
        assertTrue(slash8.containsAddress("10.255.255.255"));
        assertFalse(slash8.containsAddress("11.0.0.0"));
        assertFalse(slash8.containsAddress("9.255.255.255"));
        assertEquals(8, slash8.prefix());

        Ipv4Cidr slash16 = Ipv4Cidr.parse("172.16.0.0/16");
        assertTrue(slash16.containsAddress("172.16.255.255"));
        assertFalse(slash16.containsAddress("172.17.0.0"));
        assertTrue(slash16.contains(Ipv4Cidr.parse("172.16.0.0/24")));
        assertFalse(slash16.contains(Ipv4Cidr.parse("172.17.0.0/24")));

        Ipv4Cidr slash25 = Ipv4Cidr.parse("192.168.0.0/25");
        assertTrue(slash25.containsAddress("192.168.0.127"));
        assertFalse(slash25.containsAddress("192.168.0.128"));
        assertTrue(slash25.contains(Ipv4Cidr.parse("192.168.0.0/25")));
        assertFalse(slash25.contains(Ipv4Cidr.parse("192.168.0.0/24")));
        assertTrue(Ipv4Cidr.parse("192.168.0.0/24").contains(slash25));
    }

    @Test
    @DisplayName("非法 CIDR / IP 一律抛 IllegalArgumentException")
    void invalidInputsThrow() {
        assertThrows(IllegalArgumentException.class, () -> Ipv4Cidr.parse("10.0.0.0/33"));
        assertThrows(IllegalArgumentException.class, () -> Ipv4Cidr.parse("10.0.0.0/-1"));
        assertThrows(IllegalArgumentException.class, () -> Ipv4Cidr.parse("10.0.0.256/24"));
        assertThrows(IllegalArgumentException.class, () -> Ipv4Cidr.parse("abc"));
        assertEquals(Ipv4Cidr.parse("10.0.0.0/32"), Ipv4Cidr.parse("10.0.0.0"));
        assertThrows(IllegalArgumentException.class, () -> Ipv4Cidr.parse("10.0.0.0/"));
        assertThrows(IllegalArgumentException.class, () -> Ipv4Cidr.parseAddress("1.2.3"));
        assertThrows(IllegalArgumentException.class, () -> Ipv4Cidr.parseAddress("1.2.3.4.5"));
        assertThrows(IllegalArgumentException.class, () -> Ipv4Cidr.parseAddress("1.2.3.a"));
    }
}
