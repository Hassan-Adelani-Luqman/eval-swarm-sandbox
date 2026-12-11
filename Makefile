SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

UV            ?= uv
RUN           := $(UV) run --frozen
SANDBOX_IMAGE ?= swarm-sandbox:local
HARNESS_LABEL := swarm.harness=true
COV_MIN       ?= 90

.PHONY: help setup build-sandbox smoke-sandbox lint format typecheck test-unit test-integration \
        test-security test-faults api-schema ui-build serve verify-all cleanup-sandboxes \
        check-orphans

help: ## List available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

setup: ## Install locked Python dependencies (all extras + dev group)
	$(UV) sync --frozen --all-extras

build-sandbox: ## Build the digest-pinned hardened sandbox image
	docker build --tag $(SANDBOX_IMAGE) --file sandboxes/Dockerfile sandboxes

smoke-sandbox: ## Start the hardened stack, verify identities/egress/flags/permissions, tear down
	sandboxes/smoke_check.sh sandboxes/compose.yaml
	@$(MAKE) --no-print-directory check-orphans

lint: ## Ruff lint + format check (zero violations allowed)
	$(RUN) ruff check .
	$(RUN) ruff format --check .

format: ## Apply ruff autofixes and formatting
	$(RUN) ruff check --fix .
	$(RUN) ruff format .

typecheck: ## mypy --strict over src/ and tests/
	$(RUN) mypy

test-unit: ## Fast tests (zero Docker, zero network) with coverage gate
	$(RUN) pytest -m unit --cov=src/swarm_harness --cov-report=term-missing \
		--cov-fail-under=$(COV_MIN)

test-integration: ## End-to-end offline scenario runs via Inspect + Docker Compose
	$(RUN) pytest -m integration
	@$(MAKE) --no-print-directory check-orphans

test-security: ## Adversarial boundary tests inside live hardened containers
	$(RUN) pytest -m security
	@$(MAKE) --no-print-directory check-orphans

test-faults: ## OOM, tool-timeout and checkpoint-resume resilience tests
	$(RUN) pytest -m fault_injection
	@$(MAKE) --no-print-directory check-orphans

api-schema: ## Regenerate ui/src/api/openapi.json and the UI's generated API types
	$(RUN) python -c "import json; from swarm_harness.api.app import openapi_document; \
		print(json.dumps(openapi_document(), indent=2, sort_keys=True))" > ui/src/api/openapi.json
	cd ui && npm run gen:api

serve: ## Serve the oversight API and built UI on http://127.0.0.1:8000
	$(RUN) swarm-eval serve --runs-dir runs

ui-build: ## Install locked UI deps, typecheck and build the production bundle
	cd ui && npm ci && npm run typecheck && npm run build

verify-all: setup lint typecheck test-unit build-sandbox smoke-sandbox test-integration test-security test-faults ui-build check-orphans ## Full acceptance run (works from a fresh clone)
	@echo "verify-all: every gate passed"

cleanup-sandboxes: ## Remove containers and volumes labelled $(HARNESS_LABEL) (never touches other projects)
	@ids="$$(docker ps -aq --filter label=$(HARNESS_LABEL))"; \
	if [ -n "$$ids" ]; then docker rm --force $$ids >/dev/null; fi; \
	vols="$$(docker volume ls -q --filter label=$(HARNESS_LABEL))"; \
	if [ -n "$$vols" ]; then docker volume rm $$vols >/dev/null; fi; \
	echo "cleanup-sandboxes: removed $$(wc -w <<<"$$ids") container(s), $$(wc -w <<<"$$vols") volume(s)"

check-orphans: ## Fail if any $(HARNESS_LABEL) container is left behind
	@left="$$(docker ps -aq --filter label=$(HARNESS_LABEL))"; \
	if [ -n "$$left" ]; then echo "check-orphans: orphaned containers: $$left" >&2; exit 1; fi; \
	echo "check-orphans: zero orphaned swarm containers"
