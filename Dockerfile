# Образ всех программ: evidencestore, escollect, esverify, esmcp, esundo, esreceipt, eswitness, esgate, esview, esapprove.
# Сборка — статическая (CGO_ENABLED=0), образ — alpine: оболочка нужна первому
# запуску compose (deploy/docker/init.sh), больше ничего.
#
#   docker build -t evidencestore .
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# .git в образ не идёт (.dockerignore): версию и коммит go build взять неоткуда.
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/ ./cmd/...

FROM alpine:3.22
RUN adduser -D -H -u 10001 es
COPY --from=build /out/ /usr/local/bin/
COPY deploy/docker/init.sh /usr/local/bin/es-init
COPY deploy/docker/store.sh /usr/local/bin/es-store
# Хранилище на две машины (deploy/docker/store/compose.yaml, ES_IMAGE=evidencestore:local).
COPY configs/tsa /usr/local/share/evidencestore/tsa
COPY deploy/docker/store/entry.sh /usr/local/bin/es-docker-store
COPY deploy/docker/store/add-collector.sh /usr/local/bin/add-collector
COPY deploy/docker/try.sh /usr/local/bin/try
USER es
WORKDIR /state
# Без команды — проба (deploy/docker/try.sh).
CMD ["try"]
