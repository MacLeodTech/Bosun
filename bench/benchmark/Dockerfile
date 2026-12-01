# OWASP Benchmark (Java) built from source. Not built by CI or by default. The expected results CSV is kept at
# /expectedresults.csv so run.py can copy it out as ground truth.
FROM docker.io/library/maven:3-eclipse-temurin-17 AS build
ARG BENCHMARK_REF=master
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/OWASP-Benchmark/BenchmarkJava /src \
 && cd /src && git checkout "$BENCHMARK_REF" \
 && mvn -q -DskipTests package \
 && cp "$(ls expectedresults-*.csv | head -1)" /expectedresults.csv

FROM docker.io/library/maven:3-eclipse-temurin-17
COPY --from=build /src /src
COPY --from=build /expectedresults.csv /expectedresults.csv
# Not root: Maven keeps its repository under the user's home, so point it at the new user's.
RUN useradd --create-home bench && chown -R bench /src
USER bench
ENV MAVEN_CONFIG=/home/bench/.m2
WORKDIR /src
EXPOSE 8443
# The project's own launcher runs Jetty over TLS on 8443.
CMD ["mvn", "-q", "jetty:run-war"]
