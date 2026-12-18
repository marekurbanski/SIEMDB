#!/bin/sh
# Podaje gitowi token tylko do odczytu (SYSMON_GIT_TOKEN z .env), gdy repozytorium jest prywatne.
case "$1" in
    Username*) echo "x-access-token" ;;
    *) printf '%s\n' "${SYSMON_GIT_TOKEN:-}" ;;
esac
