VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BINARY  ?= bin/kubeseal-webgui

.PHONY: build test bench lint run-mock docker helm-lint clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o $(BINARY) ./cmd/kubeseal-webgui

test:
	go vet ./...
	go test -v -race ./...

bench:
	go test -bench=. -benchmem ./internal/crypto

run-mock:
	MOCK_ENABLED=true ENABLE_EXISTING_SEALED_SECRET_LOADING=true DISPLAY_NAME="local-mock" LOG_LEVEL=DEBUG go run ./cmd/kubeseal-webgui

docker:
	docker build --build-arg VERSION=$(VERSION) -t ghcr.io/pantheon-lab/kubeseal-webgui-go:$(VERSION) .

helm-lint:
	helm lint chart/kubeseal-webgui
	helm template test-release chart/kubeseal-webgui >/dev/null

clean:
	rm -rf bin dist coverage.out
