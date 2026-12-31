FROM golang:1.26 AS build
WORKDIR /src
COPY cmd/gospoof .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gospoof .

FROM alpine:3
RUN apk add --no-cache nftables
COPY --from=build /gospoof /usr/bin/gospoof
WORKDIR /data
ENTRYPOINT ["/usr/bin/gospoof"]
