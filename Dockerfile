# Build the review service and the loader, then run them from distroless: no
# shell, no package manager, nothing writable.
FROM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/logs ./cmd/logs \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/logloader ./cmd/logloader

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/logs /out/logloader /
USER 65532:65532
ENTRYPOINT ["/logs"]
