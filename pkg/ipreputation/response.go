package ipreputation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"unicode/utf8"
)

const maxResponseBytes = 256 << 10

// Provider schemas contain many unrelated attributes. Unknown fields are allowed,
// but duplicate keys, trailing documents and excessive nesting/tokens are not.
func validateJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("invalid reputation encoding")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	remaining := 32768
	var value func(int) error
	value = func(depth int) error {
		remaining--
		if remaining < 0 || depth > 32 {
			return fmt.Errorf("reputation JSON budget exceeded")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				name = strings.ToLower(name)
				if !ok || seen[name] {
					return fmt.Errorf("duplicate reputation field")
				}
				seen[name] = true
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return fmt.Errorf("invalid reputation object")
			}
		case '[':
			for d.More() {
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return fmt.Errorf("invalid reputation array")
			}
		default:
			return fmt.Errorf("invalid reputation delimiter")
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing reputation document")
	}
	return nil
}
func sameAddress(value string, expected netip.Addr) bool {
	got, err := netip.ParseAddr(value)
	return err == nil && got.Zone() == "" && got.Unmap() == expected.Unmap()
}

func parseVirusTotal(raw []byte, expected netip.Addr) (Verdict, bool) {
	var response struct {
		Error json.RawMessage `json:"error"`
		Data  *struct {
			ID         string `json:"id"`
			Type       string `json:"type"`
			Attributes *struct {
				Stats map[string]*int `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &response) != nil || len(response.Error) > 0 || response.Data == nil {
		return Verdict{}, false
	}
	data := response.Data
	if data.Type != "ip_address" || !sameAddress(data.ID, expected) || data.Attributes == nil {
		return Verdict{}, false
	}
	stats := data.Attributes.Stats
	for _, key := range []string{"malicious", "suspicious", "harmless", "undetected", "timeout"} {
		n := stats[key]
		if n == nil || *n < 0 || *n > 1000000 {
			return Verdict{}, false
		}
	}
	malicious, suspicious := *stats["malicious"], *stats["suspicious"]
	// A collection of timeouts or an empty analysis cannot establish no listing.
	if malicious+suspicious+*stats["harmless"]+*stats["undetected"] == 0 {
		return Verdict{}, false
	}
	return Verdict{Listed: malicious > 0, Suspicious: suspicious > 0, Score: malicious, Source: "virustotal"}, true
}
func parseAbuseIPDB(raw []byte, expected netip.Addr) (Verdict, bool) {
	var response struct {
		Errors json.RawMessage `json:"errors"`
		Data   *struct {
			IP      string `json:"ipAddress"`
			Score   *int   `json:"abuseConfidenceScore"`
			Reports *int   `json:"totalReports"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &response) != nil || len(response.Errors) > 0 || response.Data == nil {
		return Verdict{}, false
	}
	data := response.Data
	if !sameAddress(data.IP, expected) || data.Score == nil || *data.Score < 0 || *data.Score > 100 || data.Reports == nil || *data.Reports < 0 || (*data.Score > 0 && *data.Reports == 0) {
		return Verdict{}, false
	}
	// This is a provider-reported abuse signal, not an automatic blocking policy.
	return Verdict{Listed: *data.Score > 0, Score: *data.Score, Source: "abuseipdb"}, true
}
