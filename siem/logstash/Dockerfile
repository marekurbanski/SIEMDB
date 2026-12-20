# Logstash OSS z wtyczką wyjścia do OpenSearch. Gotowy obraz projektu OpenSearch jest z 2023 r., dlatego budujemy własny.
ARG LOGSTASH_VERSION=9.5.8
FROM docker.elastic.co/logstash/logstash-oss:${LOGSTASH_VERSION}
ARG PLUGIN_VERSION=2.1.1
# Dobieranie zależności wtyczki nie mieści się w domyślnym 1 GB pamięci.
RUN JRUBY_OPTS="-J-Xmx2500m" LS_JAVA_OPTS="-Xmx2500m" bin/logstash-plugin install --version ${PLUGIN_VERSION} logstash-output-opensearch
