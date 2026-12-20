# Disposable offline proof on an already available Linux dependency/Git image.
ARG TEST_IMAGE
FROM ${TEST_IMAGE}
USER 0:0
COPY src/shadai/deploy/community.py /usr/local/lib/python3.12/site-packages/shadai/deploy/community.py
COPY src/shadai/__init__.py /proof-input/src/shadai/__init__.py
COPY src/shadai/deploy/ /proof-input/src/shadai/deploy/
COPY scripts/community-setup.py /proof-input/scripts/community-setup.py
COPY requirements/runtime.txt requirements/community.lock /proof-input/requirements/
COPY tests/test_community_setup.py tests/test_linux_production_bundle.py tests/test_linux_production_compose.py tests/conftest.py /community-proof/tests/
COPY tests/linux-prod-compose-tls.py /community-proof/tests/linux-prod-compose-tls.py
COPY docker-compose.yml docker-compose.telemetry.yml /community-proof/
COPY config/shadai.yaml.example /community-proof/config/shadai.yaml.example
ENV SHADAI_COMMUNITY_TEST_ROOT=/proof-input
RUN --network=none python -m pytest -q -p no:cacheprovider /community-proof/tests/test_community_setup.py /community-proof/tests/test_linux_production_bundle.py /community-proof/tests/test_linux_production_compose.py
USER 10001:10001
RUN --network=none python -m pytest -q -p no:cacheprovider /community-proof/tests/test_community_setup.py /community-proof/tests/test_linux_production_bundle.py /community-proof/tests/test_linux_production_compose.py
