package main

import (
	"encoding/json"
	"fmt"
	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func newAlertsDurableCmd() *cobra.Command {
	var sock string
	var limit int
	cmd := &cobra.Command{Use: "durable", Short: "Read durably accepted local alerts (independent of live sinks)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if limit < 1 || limit > 100 {
			return fmt.Errorf("limit must be 1..100")
		}
		c, err := localapi.Dial(sock)
		if err != nil {
			return err
		}
		defer c.Close()
		var raw json.RawMessage
		if err := c.Call("alerts.durable", map[string]int{"limit": limit}, &raw); err != nil {
			return err
		}
		// Preserve numeric precision in raw evidence rather than decode to float64.
		if !json.Valid(raw) {
			return fmt.Errorf("invalid durable alert response")
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(raw)
	}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "path to xhelix LocalAPI socket")
	cmd.Flags().IntVar(&limit, "limit", 100, "most recent durable alerts (1..100)")
	return cmd
}
