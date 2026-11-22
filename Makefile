.PHONY: build test race vet density

build:
	go build -buildvcs=false -trimpath -o bin/tailgate ./cmd/tailgate

test:
	go test ./... -count=1

race:
	go test -race ./... -count=1

vet:
	go vet ./...

density:
	TAILGATE_DENSITY_N=1000 TAILGATE_DENSITY_MODE=control_derp TAILGATE_DENSITY_PEERS=1 go test -run '^TestGatewayDensity$$' -count=1 -v -timeout=10m .
