FROM golang:1.26 AS build
WORKDIR /src
COPY cmd/artrap .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /artrap .

FROM alpine:3
RUN apk add --no-cache nftables
COPY --from=build /artrap /usr/bin/artrap
WORKDIR /data
ENTRYPOINT ["/usr/bin/artrap"]
