package main

import (
	"ICMPTunnel/internal/proto"
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/spf13/cobra"

	"ICMPTunnel/internal/cli/clients"
	"ICMPTunnel/internal/logger"
	"ICMPTunnel/internal/tunnel"
)

func main() {
	root := &cobra.Command{
		Use:           "icmp-server",
		Short:         "ICMP-туннель: сервер и управление клиентами",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(serveCmd(), clients.Command())
	root.Version = strconv.Itoa(int(proto.Version))

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "icmp-server:", err)
		os.Exit(1)
	}
}

func serveCmd() *cobra.Command {
	var bind, db string
	var debug bool
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Запустить ICMP-сервер туннеля",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			logger.Init(debug)

			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()

			return tunnel.NewServerTunnel(bind, db).Run(ctx)
		},
	}
	f := cmd.Flags()
	f.StringVar(&bind, "bind", "0.0.0.0", "IP-адрес для прослушивания ICMP")
	f.StringVar(&db, "db", "tunnel.db", "путь к БД (ключи + клиенты)")
	f.BoolVar(&debug, "debug", false, "Включить DEBUG-логирование")
	return cmd
}
