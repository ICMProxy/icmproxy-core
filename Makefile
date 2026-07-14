BIN_DIR := bin

.PHONY: all build server client client-windows clean test vet

all: build

build: server client-cli client-windows-cli

server:
	go build -o $(BIN_DIR)/icmp-server ./cmd/server
	sudo setcap cap_net_raw,cap_net_admin+ep $(BIN_DIR)/icmp-server

client-cli:
	go build -o $(BIN_DIR)/icmp-client-cli ./cmd/client
	sudo setcap cap_net_raw+ep $(BIN_DIR)/icmp-client-cli

client-windows-cli:
	GOOS=windows GOARCH=amd64 go build -o $(BIN_DIR)/icmp-client-cli.exe ./cmd/client
	cp $(BIN_DIR)/icmp-client-cli.exe ~/win_share/icmp-client-cli.exe

test:
	go test ./...

vet:
	go vet ./...


clean:
	rm -rf $(BIN_DIR)