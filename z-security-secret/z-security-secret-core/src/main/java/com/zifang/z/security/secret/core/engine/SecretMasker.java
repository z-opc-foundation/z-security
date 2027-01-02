package com.zifang.z.security.secret.core.engine;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * 掩码 / 指纹口径 —— **报告里只出现掩码与指纹，永不出现原文**。
 *
 * <ul>
 *   <li>{@link #mask(String)}：前 4 + {@code *} 重复 {@code max(4, len-8)} + 后 4；
 *       长度不足 8 则全 {@code *}（长度与原文一致）。</li>
 *   <li>{@link #fingerprint(String)}：原文 SHA-256 的**前 12 位 hex**（小写），仅用于同值判重 / 白名单比对。</li>
 *   <li>{@link #shannonEntropy(String)}：Shannon 熵（bit / 字符）。</li>
 * </ul>
 */
public final class SecretMasker {

    private static final int VISIBLE_EDGE = 4;
    private static final int FINGERPRINT_HEX_LEN = 12;

    private SecretMasker() {
    }

    /**
     * 掩码：前 4 + {@code *} 重复 max(4, len-8) + 后 4；长度不足 8 全 {@code *}。
     *
     * @param value 原文（只用于计算，不落盘）
     * @return 掩码串
     */
    public static String mask(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        int len = value.length();
        if (len < 8) {
            return "*".repeat(len);
        }
        int stars = Math.max(4, len - VISIBLE_EDGE * 2);
        return value.substring(0, VISIBLE_EDGE) + "*".repeat(stars) + value.substring(len - VISIBLE_EDGE);
    }

    /**
     * 指纹：SHA-256 的前 12 位 hex（小写）。
     *
     * @param value 原文
     * @return 12 位 hex 指纹
     */
    public static String fingerprint(String value) {
        if (value == null) {
            return "";
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.substring(0, FINGERPRINT_HEX_LEN);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

    /**
     * Shannon 熵（bit / 字符）。
     *
     * @param value 输入串
     * @return 熵值；空串返回 0
     */
    public static double shannonEntropy(String value) {
        if (value == null || value.isEmpty()) {
            return 0.0;
        }
        int[] freq = new int[Character.MAX_VALUE + 1];
        for (int i = 0; i < value.length(); i++) {
            freq[value.charAt(i)]++;
        }
        double entropy = 0.0;
        double len = value.length();
        for (int f : freq) {
            if (f > 0) {
                double p = f / len;
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }
        return entropy;
    }
}
