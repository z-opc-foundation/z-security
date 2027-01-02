package com.zifang.z.security.network.core.domain;

/** 内置样例（zones + ruleset + segmentation）集合。 */
public record NetworkSample(Ruleset ruleset, SegmentationPolicy segmentation) {
}
