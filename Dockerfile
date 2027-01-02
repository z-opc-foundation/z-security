# 部署镜像：先在仓根执行 mvn -B -DskipTests package 产出可执行 jar，
# 再 docker build --platform linux/amd64 -t <image>:<yyyymmdd>-<main sha> .
FROM --platform=linux/amd64 docker.m.daocloud.io/library/eclipse-temurin:17-jre-jammy
LABEL maintainer="zifang"
ENV TZ=Asia/Shanghai
WORKDIR /app
COPY z-security-web/target/z-security-web-*-exec.jar /app/app.jar
EXPOSE 8098
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
