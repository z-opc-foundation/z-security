package com.zifang.z.security.secret.core.domain;

/**
 * 扫描目标 —— 一份注入进来的内容（路径 + 正文）。
 *
 * <p>引擎只在内存里比对，不写任何文件。sourceType 可空，缺省为 {@link SourceType#FILE}。
 *
 * @param path       目标路径（用于报告与路径白名单判定）
 * @param content    目标正文
 * @param sourceType 来源类型（可空）
 */
public record ScanTarget(String path, String content, SourceType sourceType) {

    public ScanTarget {
        if (path == null || path.isBlank()) {
            throw new IllegalArgumentException("扫描目标 path 不能为空");
        }
        if (content == null) {
            throw new IllegalArgumentException("扫描目标 content 不能为空: " + path);
        }
        if (sourceType == null) {
            sourceType = SourceType.FILE;
        }
    }

    /** 便捷构造：只给路径与正文（sourceType 缺省 FILE）。 */
    public ScanTarget(String path, String content) {
        this(path, content, SourceType.FILE);
    }
}
