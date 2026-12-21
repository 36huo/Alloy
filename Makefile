VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test test-live run-controller run-agent-demo clean

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/alloy-controller ./cmd/controller
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/alloy-agent ./cmd/agent

test:
	go test ./...

# Requires XRAY_BIN, ST_BIN (shadow-tls), optionally HAPROXY_BIN and LD_LIBRARY_PATH for haproxy.
test-live:
	XRAY_BIN=$(XRAY_BIN) ST_BIN=$(ST_BIN) HAPROXY_BIN=$(HAPROXY_BIN) go test ./internal/xrayapi -v -run 'TestReal'

run-controller:
	go run ./cmd/controller --listen 127.0.0.1:8080 --data ./data/alloy.db --admin-password admin

run-agent-demo:
	go run ./cmd/agent --controller http://127.0.0.1:8080 --token $(TOKEN) --state-dir ./data/agent --mock --mock-traffic

clean:
	rm -rf bin
