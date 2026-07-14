package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/spf13/cobra"

	"ICMPTunnel/internal/logger"
	"ICMPTunnel/internal/proto"
	"ICMPTunnel/pkg/icmptunnel"
)

func main() {
	var link, socks string
	var debug, localDNS, systemProxy bool
	var bypass []string

	root := &cobra.Command{
		Use:           "icmp-client",
		Short:         "ICMP-туннель: клиент с локальным SOCKS5-прокси",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(*cobra.Command, []string) error {
			ensureElevated()
			logger.Init(debug)

			cli, err := icmptunnel.NewClient(icmptunnel.Config{
				Link:        link,
				SocksAddr:   socks,
				LocalDNS:    localDNS,
				SystemProxy: systemProxy,
				BypassList:  bypass,
			})
			if err != nil {
				return fmt.Errorf("init: %w", err)
			}

			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()

			return cli.Run(ctx)
		},
	}
	f := root.Flags()
	f.StringVar(&link, "link", "", "ссылка подключения icmptun:// (обязательно)")
	f.StringVar(&socks, "socks", "0.0.0.0:1080", "адрес локального SOCKS5-прокси")
	f.BoolVar(&debug, "debug", false, "включить DEBUG-логирование")
	f.BoolVar(&localDNS, "local-dns", false, "резолвить DNS локально (по умолчанию — на сервере через туннель)")
	f.BoolVar(&systemProxy, "system-proxy", false, "прописать прокси в системные настройки ОС на время работы")
	f.StringArrayVar(&bypass, "bypass", nil, "Go regexp для хоста, трафик к которому пойдёт напрямую (можно указать несколько раз)")
	_ = root.MarkFlagRequired("link")
	root.Version = strconv.Itoa(int(proto.Version))

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "icmp-client:", err)
		os.Exit(1)
	}
}
