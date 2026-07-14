package clients

import (
	"fmt"
	"os"
	"strconv"

	"github.com/dustin/go-humanize"
	"github.com/olekukonko/tablewriter"
	"github.com/spf13/cobra"

	"ICMPTunnel/internal/storage"
	"ICMPTunnel/pkg/keylink"
)

const defaultDB = "tunnel.db"

func Command() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "clients",
		Short: "Управление клиентами туннеля",
	}
	cmd.AddCommand(addCmd(), lsCmd(), removeCmd())
	return cmd
}

func addCmd() *cobra.Command {
	var db, label, endpoint string
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Создать клиента и напечатать ссылку подключения",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runAdd(db, label, endpoint)
		},
	}
	f := cmd.Flags()
	f.StringVar(&db, "db", defaultDB, "путь к БД")
	f.StringVar(&label, "label", "", "человекочитаемое имя клиента")
	f.StringVar(&endpoint, "endpoint", "", "публичный IP сервера (обязательно для ссылки)")
	_ = cmd.MarkFlagRequired("endpoint")
	return cmd
}

func lsCmd() *cobra.Command {
	var db string
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "Показать клиентов и счётчики трафика",
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runLs(db)
		},
	}
	cmd.Flags().StringVar(&db, "db", defaultDB, "путь к БД")
	return cmd
}

func removeCmd() *cobra.Command {
	var db, id string
	cmd := &cobra.Command{
		Use:     "remove",
		Aliases: []string{"rm"},
		Short:   "Удалить клиента по client_id",
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRemove(db, id)
		},
	}
	f := cmd.Flags()
	f.StringVar(&db, "db", defaultDB, "путь к БД")
	f.StringVar(&id, "id", "", "client_id в hex (как печатает add)")
	_ = cmd.MarkFlagRequired("id")
	return cmd
}

func runAdd(db, label, endpoint string) error {
	st, err := storage.Open(db)
	if err != nil {
		return err
	}
	defer st.Close()

	_, serverPub, err := st.ServerKeys()
	if err != nil {
		return fmt.Errorf("server keys: %w", err)
	}

	c, priv, err := st.CreateClient(label)
	if err != nil {
		return err
	}

	link, err := keylink.Build(c.ClientID, priv, serverPub, endpoint, label)
	if err != nil {
		return err
	}
	fmt.Printf("client_id: %016x\n", c.ClientID)
	fmt.Printf("link:      %s\n", link)
	return nil
}

func runLs(db string) error {
	st, err := storage.Open(db)
	if err != nil {
		return err
	}
	defer st.Close()

	list, err := st.ListClients()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("клиентов нет")
		return nil
	}

	t := tablewriter.NewWriter(os.Stdout)
	t.Header("CLIENT ID", "LABEL", "RX", "TX", "LAST CONN")
	for _, c := range list {
		last := "—"
		if !c.LastConn.IsZero() {
			last = c.LastConn.Format("2006-01-02 15:04:05")
		}
		label := c.Label
		if label == "" {
			label = "—"
		}
		if err := t.Append(
			fmt.Sprintf("%016x", c.ClientID),
			label,
			humanize.Bytes(c.RxTraffic),
			humanize.Bytes(c.TxTraffic),
			last,
		); err != nil {
			return err
		}
	}
	return t.Render()
}

func runRemove(db, idStr string) error {
	id, err := strconv.ParseUint(idStr, 16, 64)
	if err != nil {
		return fmt.Errorf("некорректный id %q: %w", idStr, err)
	}

	st, err := storage.Open(db)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := st.DeleteClient(id); err != nil {
		return err
	}
	fmt.Printf("removed %016x\n", id)
	return nil
}
