# Disposable validation only. Supply identities of already available local
# images; no dependencies, daemon or credentials are installed by this proof.
ARG GIT_IMAGE
ARG TEST_IMAGE
FROM ${GIT_IMAGE} AS local-git
FROM ${TEST_IMAGE}
USER 0:0
COPY --from=local-git /usr/bin/git /usr/bin/git
COPY --from=local-git /lib/x86_64-linux-gnu/libpcre2-8.so.0* /lib/x86_64-linux-gnu/
COPY src/shadai/deploy/ /usr/local/lib/python3.12/site-packages/shadai/deploy/
COPY tests/test_linux_production_bundle.py /app/tests/test_linux_production_bundle.py
COPY docker-compose.yml docker-compose.telemetry.yml /proof-input/
COPY config/shadai.yaml.example /proof-input/config/shadai.yaml.example
ENV SHADAI_PRODUCTION_CLI_FIXTURE=/proof-input
RUN --network=none python -m pytest -q -p no:cacheprovider /app/tests/test_linux_production_bundle.py
RUN --network=none python -m shadai.deploy.production --help \
    && python -m shadai.deploy.production_control --help
USER 10001:10001
RUN --network=none python -m pytest -q -p no:cacheprovider /app/tests/test_linux_production_bundle.py
