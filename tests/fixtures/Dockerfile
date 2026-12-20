FROM alpine:3.18
RUN apk add --no-cache openssl=3.0.13-r0 ca-certificates
COPY . /app
WORKDIR /app
CMD ["./server"]
