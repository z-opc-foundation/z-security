package com.zifang.z.security.watermark.web.config;

import com.zifang.ctc.common.spi.asset.AssetManifestProvider;
import com.zifang.ctc.common.spi.asset.AssetMenu;

import java.util.ArrayList;
import java.util.List;

/**
 * {b['name']}板块资产自上报 Provider: 向 4A 中心 (z-ctc) 申报「本板块有啥」.
 *
 * <p>接口清单按前缀从宿主 MVC 自动发现 (不手抄); 菜单先报根节点, 板块可自行补树;
 * 实际是否上报听宿主 z.ctc.asset.enabled 闸门 (z-ctc-asset-starter 装配层)。
 */
public class WatermarkAssetManifestProvider implements AssetManifestProvider {

    @Override
    public String domainCode() {
        return "z-security-watermark";
    }

    @Override
    public String appName() {
        return "水印中心";
    }

    @Override
    public List<AssetMenu> menus() {
        List<AssetMenu> menus = new ArrayList<>();
        menus.add(new AssetMenu("z-security-watermark-root", "水印中心", null, null, 10));
        return menus;
    }

    @Override
    public List<String> apiPrefixes() {
        return List.of("/api/watermark");
    }
}
