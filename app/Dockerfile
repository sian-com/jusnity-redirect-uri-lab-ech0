# 教材用の3つのサービス（blog・idp・site）を1つのイメージにまとめてビルドする。
# 標準ライブラリだけを使うので、ビルド中に外部のモジュールは取得しない。
FROM golang:1.25-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=mod
COPY go.mod ./
COPY cmd ./cmd
RUN go build -trimpath -ldflags="-s -w" -o /out/blog ./cmd/blog \
 && go build -trimpath -ldflags="-s -w" -o /out/idp ./cmd/idp \
 && go build -trimpath -ldflags="-s -w" -o /out/site ./cmd/site

FROM alpine:3.22
RUN adduser -D -H -u 10001 labapp
COPY --from=build /out/ /usr/local/bin/
USER labapp
