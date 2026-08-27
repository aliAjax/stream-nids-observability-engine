FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nids ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/nids /app/nids
COPY configs/config.yaml /app/configs/config.yaml
USER nonroot:nonroot
EXPOSE 18334
ENTRYPOINT ["/app/nids", "-config", "/app/configs/config.yaml"]

