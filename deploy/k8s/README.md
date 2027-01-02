# z-security k8s 部署资产

本目录只提供可复现的部署清单：**不代跑、不改生产集群**。镜像构建后按 lead 仓 `006_部署方案/012_镜像供给纪律.md` 导入目标节点 containerd，并经 z-ops 通道发布。

> **2027-01-02 单服务收口**：原 19 个独立安全能力仓已并入本仓为 Maven 子模块（原四引擎 `audit/mask/sense/watermark` + 二期 15 个能力模块），由 `z-security-web` 一个进程统一承载全部管控面/API。对外**只保留本目录这一套 Deployment/Service**，其余能力模块不再单独部署。

当前清单镜像 tag 为 `z-security:20270102-2d08a6fb41`（以下单时的 main sha 生成）；在构建镜像后按最终 main sha 更新 tag 再导入，清单与节点 containerd 标签必须逐字一致。

## 端口（NodePort → 容器）

- `http`: `32123 -> 8098`

## 需预先创建的 Secret（只列 key 名，不含明文值）

仅既有 5 组数据源需要 Secret；二期 15 个能力模块为内存态、不连库，无需额外 DB Secret。

- `z-security-db`: `host, port, database, username, password`
- `z-security-audit-db`: `host, port, database, username, password`
- `z-security-mask-db`: `host, port, database, username, password`
- `z-security-sense-db`: `host, port, database, username, password`
- `z-security-watermark-db`: `host, port, database, username, password`

## 备注

- 构建入口为仓库根 Dockerfile，产出/COPY `z-security-web/target/z-security-web-*-exec.jar`；子模块保留的 `-web` 模块仅作内部 Maven 构件，不单独灌镜像。
- 数据库配置通过上述 Secret 注入，对应 application.yml 的 `*_DB_*` 环境变量。
