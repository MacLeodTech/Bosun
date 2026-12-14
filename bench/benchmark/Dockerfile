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
# The project's default run environment (`local`) binds Tomcat to 127.0.0.1, which the published port and the scanner
# cannot reach; `-Drunenv=remote` is its own switch for a remotely reachable Benchmark. Its launcher also runs the JVM
# with `-Djava.compiler=NONE` (a debugging aid), which makes deploying ~2,700 servlets slower than cargo's 5 minute
# deploy timeout, so the JIT stays on and the timeout is raised.
RUN sed -i '/-Djava.compiler=NONE/d; s|<timeout>300000</timeout>|<timeout>1800000</timeout>|' /src/pom.xml \
 && ! grep -q 'java.compiler=NONE' /src/pom.xml
# Not root: Maven keeps its repository under the user's home, so point it at the new user's.
RUN useradd --create-home bench && chown -R bench /src
USER bench
ENV MAVEN_CONFIG=/home/bench/.m2
WORKDIR /src
EXPOSE 8443
# The project's own launcher (runBenchmark.sh, minus `clean`) runs Tomcat over TLS through the cargo plugin.
# `initialize` creates the keystore. The plugins are fetched on first start, so the container needs network access.
CMD ["sh", "-c", "mvn -q initialize && mvn -q package cargo:run -Pdeploy -Drunenv=remote"]
