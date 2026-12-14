.PHONY: help worker-install worker-types worker-typecheck worker-test worker-dev \
	agent-build agent-test agent-vet check clean

help:
	@echo "Tether Monorepo Targets:"
	@echo "  make worker-install    Install /worker npm dependencies"
	@echo "  make worker-types      Regenerate Cloudflare binding types (wrangler types)"
	@echo "  make worker-typecheck  Type-check /worker TypeScript"
	@echo "  make worker-test       Run /worker Vitest suite"
	@echo "  make worker-dev        Run local Cloudflare Worker dev server"
	@echo "  make agent-build       Build Go CLI binary to agent/bin/tether"
	@echo "  make agent-test        Run Go unit tests"
	@echo "  make agent-vet         Run go vet"
	@echo "  make check             Run typecheck, vet, build, and all tests"
	@echo "  make clean             Remove build artifacts"

worker-install:
	cd worker && npm install

worker-types:
	cd worker && npm run cf-typegen

worker-typecheck:
	cd worker && npm run typecheck

worker-test:
	cd worker && npm test

worker-dev:
	cd worker && npm run dev

agent-build:
	cd agent && mkdir -p bin && go build -o bin/tether ./cmd/tether

agent-test:
	cd agent && go test -v ./...

agent-vet:
	cd agent && go vet ./...

check: worker-typecheck worker-test agent-vet agent-test agent-build

clean:
	rm -rf agent/bin worker/dist worker/.wrangler
