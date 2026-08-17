FROM golang:1.25-alpine3.22 AS builder
WORKDIR /app
RUN apk add --no-cache git
ARG REPO_ACCESS_TOKEN
RUN git config --global url."https://x-access-token:${REPO_ACCESS_TOKEN}@github.com".insteadOf "https://github.com"
ENV GO111MODULE=on
ENV GOPRIVATE=github.com/fastworkco/*
COPY go.mod go.sum ./
RUN go mod download -x
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags '-s -w' -o /out/auth-guard ./cmd/serve

FROM alpine:3.22
RUN apk --no-cache add ca-certificates \
	&& addgroup -g 10001 -S guard \
	&& adduser -u 10001 -S -G guard -H -s /sbin/nologin guard
WORKDIR /app
COPY --from=builder --chown=root:root --chmod=0555 /out/auth-guard /app/auth-guard
USER 10001:10001
CMD ["/app/auth-guard"]
