# DNSid cross-SDK compliance test kit.
# SDK checkouts default to sibling directories of the dnsid repo; override:
#   make run DNSID_TS_DIR=/path/to/dnsid-ts
DNSID_GO_DIR ?= $(HOME)/dnsid-go
DNSID_TS_DIR ?= $(HOME)/dnsid-ts
DNSID_PY_DIR ?= $(HOME)/dnsid-py
DNSID_COOKBOOK_DIR ?= $(HOME)/dnsid-cookbook
export DNSID_GO_DIR DNSID_TS_DIR DNSID_PY_DIR

.PHONY: entity-naming setup run c2sp-matrix hosted-create local-registry clean ts-build shims/go/dnsid-shim .venv

entity-naming:
	python3 ci/test_entity_naming.py
	python3 ci/check_entity_naming.py . "$(DNSID_GO_DIR)" "$(DNSID_TS_DIR)" "$(DNSID_PY_DIR)" "$(DNSID_COOKBOOK_DIR)"

setup: shims/go/dnsid-shim ts-build .venv

shims/go/dnsid-shim: shims/go/*.go shims/go/go.mod
	cd shims/go && rm -f go.work go.work.sum && \
		go work init . "$(DNSID_GO_DIR)" && \
		go build -o dnsid-shim .

ts-build:
	cd "$(DNSID_TS_DIR)" && npm ci --silent && npm run build --silent

.venv:
	test -x .venv/bin/python || uv venv .venv
	uv pip install -p .venv pyyaml cryptography -e "$(DNSID_PY_DIR)"

run: setup
	.venv/bin/python harness/generate_c2sp_fixtures.py --check
	.venv/bin/python harness/generate_wba_fixtures.py --check
	.venv/bin/python -m unittest discover -s harness -p 'test_*.py'
	.venv/bin/python harness/c2sp_event_identity_check.py
	.venv/bin/python harness/run.py --out report.md

c2sp-matrix: ts-build .venv
	cd shims/go && rm -f go.work go.work.sum && go work init . "$(DNSID_GO_DIR)"
	.venv/bin/python harness/c2sp_matrix.py

# Hosted-flow parity: each SDK's configured create() against cmd/local-registry
# (start it with `make local-registry`). Appends its table to report.md.
# HOSTED_CREATE_ARGS=--emulator runs without a local registry.
# See docs/hosted-flow-tests.md.
LOCAL_REGISTRY_IMAGE ?= ghcr.io/identity-digital/dnsid-local-registry:main
LOCAL_REGISTRY_NAME ?= dnsid-hosted-create
LOCAL_REGISTRY_PORT ?= 7755
HOSTED_CREATE_ARGS ?=

local-registry:
	-docker rm -f $(LOCAL_REGISTRY_NAME) >/dev/null 2>&1
	docker run -d --pull always --name $(LOCAL_REGISTRY_NAME) -p 127.0.0.1:$(LOCAL_REGISTRY_PORT):7755 "$(LOCAL_REGISTRY_IMAGE)" \
		sh -c 'printf "zone: test\n" > /tmp/dnsid-local.yml && exec local-registry serve --config /tmp/dnsid-local.yml --state /tmp/state --listen 0.0.0.0:7755'

hosted-create: ts-build .venv
	cd shims/go && rm -f go.work go.work.sum && go work init . "$(DNSID_GO_DIR)"
	DNSID_REGISTRY_REVISION="$$(docker inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' $(LOCAL_REGISTRY_NAME) 2>/dev/null)" \
		.venv/bin/python harness/hosted_create.py --out report.md --registry-url http://127.0.0.1:$(LOCAL_REGISTRY_PORT) $(HOSTED_CREATE_ARGS)

clean:
	-docker rm -f $(LOCAL_REGISTRY_NAME) >/dev/null 2>&1
	rm -rf .venv shims/go/dnsid-shim shims/go/foundrycreate-bin shims/go/go.work shims/go/go.work.sum report.md
