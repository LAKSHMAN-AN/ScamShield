# Multi-stage production Dockerfile for SCAMSHIELD (Railway / Render / Fly.io / Docker)
# Stage 1: Build executable JAR using Maven + JDK 21
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app

COPY pom.xml .
RUN mvn -B -q dependency:go-offline

COPY src ./src
RUN mvn -B -q package -DskipTests

# Stage 2: Minimal non-root Java 21 runtime image
FROM eclipse-temurin:21-jre-alpine
WORKDIR /app

RUN addgroup -S scamshield && adduser -S scamshield -G scamshield \
    && mkdir -p /app/logs && chown -R scamshield:scamshield /app

COPY --from=build /app/target/scamshield.jar /app/scamshield.jar

# Bind 0.0.0.0 inside containers so cloud reverse proxies can reach the app
ENV SERVER_ADDRESS=0.0.0.0 \
    SERVER_PORT=8088 \
    JAVA_OPTS="-Xms128m -Xmx512m -Djava.awt.headless=true"

USER scamshield
EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
  CMD sh -c 'wget -qO- "http://127.0.0.1:${PORT:-${SERVER_PORT:-8088}}/api/health" >/dev/null || exit 1'

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/scamshield.jar"]
