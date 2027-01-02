# z-security k8s 部署资产

本目录只提供可复现的部署清单：**不代跑、不改生产集群**。镜像构建后按 lead 仓 `006_部署方案/012_镜像供给纪律.md` 导入目标节点 containerd，并经 z-ops 通道发布。

当前清单镜像 tag 为 `z-security:20270102-2d08a6fb41`（以下单时的 main sha 生成）；在构建镜像后按最终 main sha 更新 tag 再导入，清单与节点 containerd 标签必须逐字一致。

## 端口（NodePort → 容器）

- `http`: `32123 -> 8098`

## 需预先创建的 Secret（只列 key 名，不含明文值）

- `z-security-db`: `host, port, database, username, password`
- `z-security-audit-db`: `host, port, database, username, password`
- `z-security-mask-db`: `host, port, database, username, password`
- `z-security-sense-db`: `host, port, database, username, password`
- `z-security-watermark-db`: `host, port, database, username, password`

## 备注

- `*-web` 已补 classifier `exec` repackage，产出 `*-exec.jar`；普通 library jar 不受影响。
- 数据库配置通过上述 Secret 注入，对应 application.yml 的 `*_DB_*` 环境变量。
