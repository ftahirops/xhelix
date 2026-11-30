// Package incidentscore adapts stamped alerts to chain-keyed lineagescore
// signals (roadmap P2b-H). It is the glue between pkg/chainkey (which key an
// event belongs to) and pkg/lineagescore (the scorer); the daemon and the VM
// lineage regression use the same code. EVIDENCE ONLY.
package incidentscore

import (
	"net"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/chainkey"
	"github.com/xhelix/xhelix/pkg/lineagescore"
	"github.com/xhelix/xhelix/pkg/model"
)

// Scorer adapts a model.Alert to a chain-keyed lineagescore.Signal.
type Scorer struct {
	Eng       *lineagescore.Engine
	Ancestors func(pid uint32, depth int) []model.ProcNode // nil = no tree hint
}

// treeHint names the topmost known ancestor generation of pid ("pid.startns"),
// the same tree walk the pre-P2b-H scorer used for unrooted events.
func (s *Scorer) treeHint(pid uint32) string {
	if s.Ancestors == nil || pid == 0 {
		return ""
	}
	anc := s.Ancestors(pid, 16)
	if len(anc) == 0 {
		return ""
	}
	top := anc[len(anc)-1]
	return strconv.FormatUint(uint64(top.PID), 10) + "." + strconv.FormatUint(top.StartNs, 10)
}

// label keeps a short [A-Za-z0-9._:-] token; anything else is dropped. Used for
// every tag-derived string that lands in an incident alert.
func Label(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func cleanIPTag(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return ""
}

func shortGen(g string) string {
	// pid.start.pidns.boot -> pid.start
	parts := strings.SplitN(g, ".", 3)
	if len(parts) < 2 {
		return ""
	}
	return parts[0] + "." + parts[1]
}

// SignalFor builds the scoring signal for alert a with weight w.
func (s *Scorer) SignalFor(a model.Alert, w int) lineagescore.Signal {
	ev := a.Event
	// The process-tree walk (Ancestors(pid,16)) is only needed for the labelled
	// tree fallback of an UNROOTED event; a rooted event never uses it.
	res, rooted := chainkey.Rooted(&ev)
	if !rooted {
		res = chainkey.Of(&ev, chainkey.Opts{Tree: s.treeHint(ev.PID)})
	}
	kind := string(res.Kind)
	if res.Kind == chainkey.KindNone {
		kind = "unkeyed"
	}
	t := ev.Tags
	ctx := lineagescore.Context{ChainID: res.ChainID}
	if res.Linked {
		// the incident is the WRITER's: report the writer's context
		ctx.RootType = Label(t["dropped_by_root_type"], 24)
		ctx.RequestID = Label(t["dropped_by_request_id"], 64)
		if ip := cleanIPTag(t["dropped_by_ingress_ip"]); ip != "" {
			ctx.Ingress = ip
		}
	} else if res.Kind.Rooted() {
		ctx.RootType = Label(t["root_type"], 24)
		ctx.Phase = Label(t["phase"], 16)
		ctx.RequestID = Label(t["request_id"], 64)
		if t["ingress_conn_level"] == "true" {
			if ip := cleanIPTag(t["ingress_ip"]); ip != "" {
				ctx.Ingress = ip
				if p := Label(t["ingress_port"], 6); p != "" {
					ctx.Ingress = net.JoinHostPort(ip, p)
				}
			}
		}
	}
	camp, _ := chainkey.Campaign(&ev)
	// A campaign is only fed by CHAIN-keyed signals: a fallback-keyed (unrooted)
	// event never joins a campaign.
	if !res.Kind.Rooted() {
		camp = ""
	}
	conn := ""
	if t["kind"] == "net_connect" {
		// one TCP connect is reported by both the connect tracepoint and the
		// tcp_connect kprobe: the destination identifies it for the scorer's
		// duplicate suppression
		if ip, port := cleanIPTag(t["dst_ip"]), Label(t["dst_port"], 6); ip != "" && port != "" {
			conn = net.JoinHostPort(ip, port)
		}
	}
	return lineagescore.Signal{
		PID: ev.PID, RuleID: a.RuleID, Weight: w, At: ev.Time, Reason: a.Reason,
		Key: res.Key, KeyKind: kind, Linked: res.Linked, Merged: res.Merged,
		Inherited: res.Inherited, LinkedFrom: res.LinkedFrom, Conn: conn,
		Campaign: camp, Sensor: Label(ev.Sensor, 32), Kind: Label(t["kind"], 32),
		PIDGen: shortGen(chainkey.PIDGeneration(&ev)), Ctx: ctx,
		Sensitive: lineagescore.TagsSensitive(t), PublicDst: t["kind"] == "net_connect" && lineagescore.PublicIP(t["dst_ip"]),
	}
}

// Observe scores a weighted alert and returns the chain verdict (nil if none)
// and the campaign verdict (nil if none).
func (s *Scorer) Observe(a model.Alert, w int) (chain, camp *lineagescore.Verdict) {
	return s.Eng.ObserveBoth(s.SignalFor(a, w))
}
