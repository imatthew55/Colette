FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod *.go dashboard.html ./
RUN CGO_ENABLED=0 go build -trimpath -o /exposure . && mkdir /data

FROM scratch
COPY --from=build /exposure /exposure
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
ENV PORT=8080 EXPOSURE_FILE=/data/exposure.journal
ENTRYPOINT ["/exposure"]
