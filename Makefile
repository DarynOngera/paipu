BIN := bin/security-pipeline

.PHONY: all build test vet fmt clean install

all: build

build:
	go build -o $(BIN) ./cmd/security-pipeline

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

install: build
	install -m 0755 $(BIN) /usr/local/bin/security-pipeline

clean:
	rm -rf bin
