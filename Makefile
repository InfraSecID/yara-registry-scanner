SHELL := /bin/bash
IMG   ?= yara-registry-scanner:local
GO    ?= go
PY    ?= python3

.PHONY: help up down build test lint rules-test security clean

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

up: ## Start full stack
	docker compose up -d --build

down: ## Stop stack
	docker compose down

build: ## Build scanner image
	docker build --build-arg VERSION=$$(git describe --tags --always --dirty 2>/dev/null || echo dev) -t $(IMG) .

test: ## Run Go tests
	$(GO) test ./... -race -count=1

lint: ## go vet + golangci-lint
	$(GO) vet ./...
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; else echo "golangci-lint not installed; go vet passed"; fi

rules-test: ## Test YARA rules against fixtures
	$(PY) tests/harness/scan_test.py tests/fixtures --rules-dir rules --verify

security: ## Run govulncheck + gitleaks + trivy (see SECURITY.md)
	@command -v govulncheck >/dev/null 2>&1 || { echo "govulncheck missing: go install golang.org/x/vuln/cmd/govulncheck@latest"; exit 1; }
	govulncheck ./...
	@command -v gitleaks >/dev/null 2>&1 || { echo "gitleaks missing: https://github.com/gitleaks/gitleaks"; exit 1; }
	gitleaks detect --source . -v
	@command -v trivy >/dev/null 2>&1 || { echo "trivy missing: https://github.com/aquasecurity/trivy"; exit 1; }
	trivy fs --severity HIGH,CRITICAL --exit-code 1 .

clean: ## Cleanup local artifacts and compose volumes
	rm -rf tmp scans dist bin coverage.* *.test
	docker compose down -v --remove-orphans 2>/dev/null || true
