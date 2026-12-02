# DNSid cross-SDK compliance test kit.
# SDK checkouts default to sibling directories of the dnsid repo; override:
#   make run DNSID_TS_DIR=/path/to/dnsid-ts
DNSID_GO_DIR ?= $(HOME)/dnsid-go
DNSID_TS_DIR ?= $(HOME)/dnsid-ts
DNSID_PY_DIR ?= $(HOME)/dnsid-py
DNSID_COOKBOOK_DIR ?= $(HOME)/dnsid-cookbook
export DNSID_GO_DIR DNSID_TS_DIR DNSID_PY_DIR

.PHONY: entity-naming setup run c2sp-matrix hosted-create clean ts-build shims/go/dnsid-shim .venv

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

# Hosted-flow parity: each SDK's configured create() against the registry
# emulator. Appends its table to report.md. See docs/hosted-flow-tests.md.
hosted-create: ts-build .venv
	cd shims/go && rm -f go.work go.work.sum && go work init . "$(DNSID_GO_DIR)"
	.venv/bin/python harness/hosted_create.py --out report.md

clean:
	rm -rf .venv shims/go/dnsid-shim shims/go/foundrycreate-bin shims/go/go.work shims/go/go.work.sum report.md
