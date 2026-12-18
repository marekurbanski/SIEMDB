# Kontener aktualizacji: git + klient Dockera. Logika jest w scripts/, więc zmienia się razem z repozytorium.
FROM alpine:3
RUN apk add --no-cache git jq tzdata coreutils findutils docker-cli docker-cli-compose docker-cli-buildx
