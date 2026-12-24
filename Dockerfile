FROM alpine:3.25
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 1000 relay
COPY geminipc-relay /usr/local/bin/geminipc-relay
USER 1000:1000
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/geminipc-relay"]
