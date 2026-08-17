BINARY      := auth-guard
CMD         := ./cmd/serve
PKGS        := ./...
BIN_DIR     := bin
COVER_FILE  := coverage.out
POLICY      ?= policy.example.json

GO          ?= go
GOFLAGS     ?=
STUB_PORT   ?= 4433
REDIS_PORT  ?= 6379
REDIS_NAME  ?= authguard-redis
PG_NAME     ?= authguard-postgres
PG_PORT     ?= 5433
PG_DSN      ?= postgres://authguard:authguard@127.0.0.1:$(PG_PORT)/authguard?sslmode=disable
STUB_PID    := /tmp/auth-guard-stub.pid
STUB_LOG    := /tmp/auth-guard-stub.log

GUARD_LISTEN_ADDR        ?= :8080
GUARD_ADMIN_ADDR         ?= 127.0.0.1:9090
GUARD_IDENTIFIER_PEPPER  ?= $(shell openssl rand -hex 32)
GUARD_LOG_LEVEL          ?= debug

DEV_ENV := \
	GUARD_KRATOS_PUBLIC_URL=http://127.0.0.1:$(STUB_PORT) \
	GUARD_IDENTIFIER_PEPPER=$(GUARD_IDENTIFIER_PEPPER) \
	GUARD_REDIS_ADDR=127.0.0.1:$(REDIS_PORT) \
	GUARD_LISTEN_ADDR=$(GUARD_LISTEN_ADDR) \
	GUARD_ADMIN_ADDR=$(GUARD_ADMIN_ADDR) \
	GUARD_TRUSTED_PROXY_CIDRS=127.0.0.1/32 \
	GUARD_LOG_LEVEL=$(GUARD_LOG_LEVEL)

VALIDATE_ENV := \
	GUARD_KRATOS_PUBLIC_URL=http://127.0.0.1:$(STUB_PORT) \
	GUARD_IDENTIFIER_PEPPER=$(GUARD_IDENTIFIER_PEPPER)

.DEFAULT_GOAL := help
.PHONY: help build install run run-env policy-check test test-race cover cover-html bench \
        fmt vet lint tidy verify vuln check clean \
        redis-up redis-down redis-flush redis-keys \
        pg-up pg-down pg-psql migrate test-integration \
        stub-up stub-down dev-up dev-down smoke \
        demo-up demo-down demo-logs demo-rebuild

help:
	@echo "auth-guard"
	@echo ""
	@echo "  build        compile to $(BIN_DIR)/$(BINARY)"
	@echo "  install      install $(BINARY) into GOBIN"
	@echo "  run          run against the local stub + redis (see dev-up)"
	@echo "  run-env      run with variables sourced from .env"
	@echo "               pass binary flags via ARGS, e.g. make run-env ARGS=-reap=false"
	@echo "  policy-check validate POLICY=$(POLICY) and exit"
	@echo "  migrate      apply the database schema, then exit"
	@echo ""
	@echo "  test         go test"
	@echo "  test-race    go test -race"
	@echo "  cover        coverage summary"
	@echo "  cover-html   coverage in a browser"
	@echo "  bench        go test -bench"
	@echo ""
	@echo "  fmt          gofmt -w"
	@echo "  vet          go vet"
	@echo "  lint         golangci-lint, falls back to vet"
	@echo "  tidy         go mod tidy"
	@echo "  verify       fail if gofmt or go.mod are dirty"
	@echo "  vuln         govulncheck"
	@echo "  check        verify + vet + lint + test-race"
	@echo ""
	@echo "  dev-up       start redis + stub kratos"
	@echo "  dev-down     stop both"
	@echo "  redis-flush  drop all authguard: velocity keys"
	@echo "  redis-keys   list current velocity keys"
	@echo "  smoke        curl the allowlist and a denied path"
	@echo ""
	@echo "  demo-up      docker compose stack + captcha demo page on :8081"
	@echo "  demo-down    stop it and drop the volumes"
	@echo "  demo-logs    follow auth-guard logs"
	@echo "  demo-rebuild rebuild the auth-guard image and restart it"
	@echo ""
	@echo "  clean        remove build and coverage artifacts"

build:
	$(GO) build $(GOFLAGS) -trimpath -ldflags '-s -w' -o $(BIN_DIR)/$(BINARY) $(CMD)

install:
	$(GO) install $(GOFLAGS) -trimpath $(CMD)

run:
	$(DEV_ENV) $(GO) run $(CMD) $(ARGS)

run-env:
	@test -f .env || { echo "no .env, copy .env.example first"; exit 1; }
	set -a && . ./.env && set +a && $(GO) run $(CMD) $(ARGS)

policy-check:
	@$(VALIDATE_ENV) GUARD_POLICY_FILE=$(POLICY) $(GO) run $(CMD) -validate

test:
	$(GO) test $(GOFLAGS) $(PKGS)

test-race:
	$(GO) test $(GOFLAGS) -race -count=1 $(PKGS)

cover:
	$(GO) test $(GOFLAGS) -covermode=atomic -coverprofile=$(COVER_FILE) $(PKGS)
	$(GO) tool cover -func=$(COVER_FILE) | tail -n 1

cover-html: cover
	$(GO) tool cover -html=$(COVER_FILE)

bench:
	$(GO) test $(GOFLAGS) -run '^$$' -bench . -benchmem $(PKGS)

fmt:
	gofmt -s -w .

vet:
	$(GO) vet $(PKGS)

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run; \
	else \
		echo "golangci-lint not installed, running go vet"; \
		$(GO) vet $(PKGS); \
	fi

tidy:
	$(GO) mod tidy

verify:
	@out=$$(gofmt -s -l .); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	@$(GO) mod tidy
	@git diff --quiet -- go.mod go.sum 2>/dev/null || { echo "go.mod/go.sum not tidy"; exit 1; }

vuln:
	@command -v govulncheck >/dev/null 2>&1 || $(GO) install golang.org/x/vuln/cmd/govulncheck@latest
	govulncheck $(PKGS)

check: verify vet lint test-race policy-check

redis-up:
	@if redis-cli -p $(REDIS_PORT) ping >/dev/null 2>&1; then \
		echo "redis already answering on 127.0.0.1:$(REDIS_PORT)"; \
	elif docker start $(REDIS_NAME) >/dev/null 2>&1 || \
	     docker run -d --name $(REDIS_NAME) -p $(REDIS_PORT):6379 redis:7-alpine >/dev/null; then \
		echo "redis on 127.0.0.1:$(REDIS_PORT)"; \
	else \
		echo "could not start redis on $(REDIS_PORT), set REDIS_PORT= to pick another"; exit 1; \
	fi

redis-down:
	@docker rm -f $(REDIS_NAME) 2>/dev/null || true

pg-up:
	@if docker start $(PG_NAME) >/dev/null 2>&1 || \
	    docker run -d --name $(PG_NAME) -p $(PG_PORT):5432 \
	      -e POSTGRES_USER=authguard -e POSTGRES_PASSWORD=authguard -e POSTGRES_DB=authguard \
	      postgres:16-alpine >/dev/null; then \
		printf 'waiting for postgres'; \
		for i in $$(seq 1 30); do \
			if docker exec $(PG_NAME) pg_isready -U authguard -q 2>/dev/null; then \
				echo " ready on 127.0.0.1:$(PG_PORT)"; exit 0; \
			fi; \
			printf '.'; sleep 1; \
		done; \
		echo " timed out"; exit 1; \
	else \
		echo "could not start postgres on $(PG_PORT), set PG_PORT= to pick another"; exit 1; \
	fi

pg-down:
	@docker rm -f $(PG_NAME) >/dev/null 2>&1 || true

migrate:
	@test -f .env || { echo "no .env, copy .env.example first"; exit 1; }
	set -a && . ./.env && set +a && $(GO) run $(CMD) -migrate

pg-psql:
	@docker exec -it $(PG_NAME) psql -U authguard -d authguard

test-integration: pg-up
	GUARD_TEST_POSTGRES_DSN="$(PG_DSN)" $(GO) test $(GOFLAGS) -count=1 ./internal/postgres/...

redis-flush:
	@redis-cli -p $(REDIS_PORT) --scan --pattern 'authguard:*' | xargs -r redis-cli -p $(REDIS_PORT) del

redis-keys:
	@redis-cli -p $(REDIS_PORT) --scan --pattern 'authguard:*'

stub-up:
	@if [ -f $(STUB_PID) ] && kill -0 "$$(cat $(STUB_PID))" 2>/dev/null; then \
		echo "stub already running (pid $$(cat $(STUB_PID)))"; \
	else \
		STUB_PORT=$(STUB_PORT) python3 scripts/stub-kratos.py > $(STUB_LOG) 2>&1 & \
		echo $$! > $(STUB_PID); \
		echo "stub-kratos on 127.0.0.1:$(STUB_PORT), log $(STUB_LOG)"; \
	fi

stub-down:
	@if [ -f $(STUB_PID) ]; then kill "$$(cat $(STUB_PID))" 2>/dev/null || true; rm -f $(STUB_PID); fi

dev-up: redis-up stub-up

dev-down: stub-down redis-down

smoke:
	@base=http://127.0.0.1$(GUARD_LISTEN_ADDR); \
	for p in /self-service/login/browser /sessions/whoami /schemas/default \
	         /identities /admin/identities /metrics/prometheus; do \
		printf '%-28s %s\n' "$$p" "$$(curl -s -o /dev/null -w '%{http_code}' $$base$$p)"; \
	done

demo-up:
	docker compose up -d --build
	@echo "demo on http://localhost:8081"

demo-down:
	docker compose down -v

demo-logs:
	docker compose logs -f auth-guard

demo-rebuild:
	docker compose up -d --build auth-guard

clean:
	rm -rf $(BIN_DIR) $(COVER_FILE)
	rm -f $(STUB_PID) $(STUB_LOG)
