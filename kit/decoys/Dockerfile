FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /web .

FROM scratch
COPY --from=build /web /web
COPY pages /pages
USER 65532:65532
ENTRYPOINT ["/web"]
