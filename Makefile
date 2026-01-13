.PHONY: help build docker-build docker-up docker-down docker-logs clean test

help:
	@echo "Secure Vault - Makefile commands:"
	@echo "  make build         - Build server and CLI locally"
	@echo "  make docker-build  - Build Docker images"
	@echo "  make docker-up     - Start services with Docker Compose"
	@echo "  make docker-down   - Stop services"
	@echo "  make docker-logs   - View service logs"
	@echo "  make test          - Run tests"
	@echo "  make clean         - Clean build artifacts"

build:
	@echo "Building vault-server..."
	go build -o bin/vault-server ./cmd/server
	@echo "Building vault-cli..."
	go build -o bin/vault-cli ./cmd/cli
	@echo "Done! Binaries in bin/"

docker-build:
	docker-compose build

docker-up:
	docker-compose up -d
	@echo "Services started!"
	@echo "API: http://localhost:8080"
	@echo "Health check: curl http://localhost:8080/health"

docker-down:
	docker-compose down

docker-logs:
	docker-compose logs -f

test:
	go test ./... -v

clean:
	rm -rf bin/
	docker-compose down -v

install-deps:
	go mod download
	go mod tidy
