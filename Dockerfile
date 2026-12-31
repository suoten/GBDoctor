# GBDoctor 多阶段构建
# 构建: docker build -t gbdoctor .
# 运行: docker run -d -p 8080:8080 -p 5060:5060/udp --name gbdoctor gbdoctor

FROM golang:1.25-alpine AS builder

WORKDIR /src

# 先复制依赖清单以利用构建缓存
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# 纯 Go 实现，CGO_ENABLED=0 静态编译（Linux 容器内使用 web 模式，
# 桌面模式仅限 Windows 本机运行，不在容器内构建）
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -trimpath \
    -o /out/gbdoctor ./cmd/gbdoctor/

FROM alpine:3.20

LABEL org.opencontainers.image.title="GBDoctor" \
      org.opencontainers.image.description="GB/T 28181 接入诊断工具" \
      org.opencontainers.image.licenses="MIT"

RUN addgroup -S gbdoctor && adduser -S -G gbdoctor gbdoctor \
    && mkdir -p /var/lib/gbdoctor/reports /var/log/gbdoctor \
    && chown -R gbdoctor:gbdoctor /var/lib/gbdoctor /var/log/gbdoctor

COPY --from=builder /out/gbdoctor /usr/local/bin/gbdoctor

USER gbdoctor

EXPOSE 8080 5060/udp 5060/tcp

VOLUME ["/var/lib/gbdoctor/reports", "/var/log/gbdoctor"]

ENTRYPOINT ["/usr/local/bin/gbdoctor"]
CMD ["web", "-port", "8080", "-no-open"]
