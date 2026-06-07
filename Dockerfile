FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN go build -trimpath -ldflags="-s -w" -o /out/sthunt ./cmd/sthunt

FROM alpine:3.20
RUN adduser -D -u 10001 sthunt
COPY --from=build /out/sthunt /usr/local/bin/sthunt
USER sthunt
WORKDIR /work
ENTRYPOINT ["sthunt"]

