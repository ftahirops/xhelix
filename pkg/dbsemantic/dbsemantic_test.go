package dbsemantic

import (
	"encoding/binary"
	"strings"
	"testing"
)

func mysqlQuery(sql string) []byte {
	// [len:3][seq:1][0x03 COM_QUERY][sql]
	payload := append([]byte{0x03}, []byte(sql)...)
	b := make([]byte, 4, 4+len(payload))
	b[0], b[1], b[2] = byte(len(payload)), byte(len(payload)>>8), byte(len(payload)>>16)
	return append(b, payload...)
}

func TestParseMySQL(t *testing.T) {
	r, ok := Parse("mysql", mysqlQuery("SELECT * FROM wp_posts WHERE id=1"))
	if !ok || r.Verb != "SELECT" || r.Object != "wp_posts" {
		t.Errorf("mysql SELECT = %+v ok=%v", r, ok)
	}
	r, ok = Parse("mysql", mysqlQuery("UPDATE `wp`.`wp_users` SET x=1"))
	if !ok || r.Verb != "UPDATE" || r.Object != "wp_users" {
		t.Errorf("mysql UPDATE = %+v ok=%v", r, ok)
	}
	// A handshake / non-COM_QUERY packet is not classified.
	if _, ok := Parse("mysql", []byte{10, 0, 0, 0, 0x01, 'x'}); ok {
		t.Error("non-query mysql packet should not classify")
	}
}

func TestParsePostgres(t *testing.T) {
	query := []byte("DELETE FROM users\x00")
	b := make([]byte, 5, 5+len(query))
	b[0] = 'Q'
	binary.BigEndian.PutUint32(b[1:5], uint32(4+len(query)))
	b = append(b, query...)
	r, ok := Parse("postgres", b)
	if !ok || r.Verb != "DELETE" || r.Object != "users" {
		t.Errorf("pg DELETE = %+v ok=%v", r, ok)
	}
}

func TestSQLFingerprintNormalizesWhitespaceAndLiteralValues(t *testing.T) {
	queries := []string{
		"SELECT * FROM users WHERE email = 'alice@example.test' AND id = 123",
		"select  *  from users where email='bob@example.test' and id=987654",
		"SELECT /* request marker */ * FROM users WHERE email='secret''value' AND id=4",
	}
	var fingerprint string
	for i, query := range queries {
		result, ok := Parse("mysql", mysqlQuery(query))
		if !ok {
			t.Fatalf("query %d not parsed", i)
		}
		if !strings.HasPrefix(result.QueryFingerprint, "sql1:") {
			t.Fatalf("query %d missing versioned fingerprint: %+v", i, result)
		}
		if strings.Contains(result.QueryFingerprint, "alice") || strings.Contains(result.QueryFingerprint, "secret") {
			t.Fatalf("fingerprint exposed query literal: %q", result.QueryFingerprint)
		}
		if i == 0 {
			fingerprint = result.QueryFingerprint
		} else if result.QueryFingerprint != fingerprint {
			t.Fatalf("equivalent query shapes differ: %q != %q", result.QueryFingerprint, fingerprint)
		}
	}
}

func TestSQLFingerprintOmitsMalformedLiteralShape(t *testing.T) {
	result, ok := Parse("mysql", mysqlQuery("SELECT * FROM users WHERE name='truncated"))
	if !ok {
		t.Fatal("coarse verb/object parsing should remain available")
	}
	if result.QueryFingerprint != "" {
		t.Fatalf("fingerprint should be omitted for unterminated literal: %q", result.QueryFingerprint)
	}
}

func TestSQLFingerprintRedactsPostgresDollarAndHexLiterals(t *testing.T) {
	first := normalizedSQLFingerprint("SELECT data FROM users WHERE token=$secret$first-private-value$secret$ AND id=0xdeadbeef")
	second := normalizedSQLFingerprint("select data from users where token=$secret$second-private-value$secret$ and id=0xfeed1234")
	if first == "" || first != second {
		t.Fatalf("literal values must not affect normalized fingerprint: %q != %q", first, second)
	}
	if got := normalizedSQLFingerprint("SELECT data FROM users WHERE token=$secret$unterminated"); got != "" {
		t.Fatalf("unterminated dollar literal should not be fingerprinted: %q", got)
	}
	for _, query := range []string{"SELECT * FROM users /*! FORCE INDEX (x) */", "SELECT * FROM users /*+ INDEX(x) */"} {
		if got := normalizedSQLFingerprint(query); got != "" {
			t.Fatalf("semantics-bearing comment should disable fingerprint: %q", got)
		}
	}
	for _, query := range []string{"SELECT * FROM users -- dialect comment", "SELECT * FROM users WHERE name='escaped\\'value'", "SELECT * FROM users /* outer /* nested */ comment */"} {
		if got := normalizedSQLFingerprint(query); got != "" {
			t.Fatalf("ambiguous SQL syntax should disable fingerprint: %q", got)
		}
	}
}

func TestSQLFingerprintRedactsEmptyTagDollarQuotedLiteral(t *testing.T) {
	first := normalizedSQLFingerprint("SELECT data FROM users WHERE token=$$private-one$$")
	second := normalizedSQLFingerprint("SELECT data FROM users WHERE token=$$private-two$$")
	if first == "" || first != second {
		t.Fatalf("empty-tag dollar literal values must be redacted: %q != %q", first, second)
	}
}

func TestSQLFingerprintPreservesIdentifierCase(t *testing.T) {
	upper := normalizedSQLFingerprint(`SELECT * FROM "User" WHERE id=1`)
	lower := normalizedSQLFingerprint(`SELECT * FROM "user" WHERE id=1`)
	if upper == "" || lower == "" || upper == lower {
		t.Fatalf("case-sensitive identifiers were conflated: %q %q", upper, lower)
	}
}

func TestSQLFingerprintRedactsBooleanLiteralValues(t *testing.T) {
	first := normalizedSQLFingerprint("SELECT * FROM users WHERE enabled=true")
	second := normalizedSQLFingerprint("SELECT * FROM users WHERE enabled=FALSE")
	if first == "" || first != second {
		t.Fatalf("boolean literal values must be redacted: %q != %q", first, second)
	}
}

func TestParseRedis(t *testing.T) {
	r, ok := Parse("redis", []byte("*2\r\n$3\r\nGET\r\n$11\r\nsession:abc\r\n"))
	if !ok || r.Verb != "GET" || r.Object != "session:" {
		t.Errorf("redis GET = %+v ok=%v", r, ok)
	}
	r, ok = Parse("redis", []byte("SET foo bar\r\n"))
	if !ok || r.Verb != "SET" || r.Object != "foo" {
		t.Errorf("redis inline SET = %+v ok=%v", r, ok)
	}
}

func TestEngineForPort(t *testing.T) {
	for p, want := range map[string]string{"3306": "mysql", "5432": "postgres", "6379": "redis", "80": ""} {
		if got := EngineForPort(p); got != want {
			t.Errorf("EngineForPort(%s)=%q want %q", p, got, want)
		}
	}
}

func TestParseRejectsMalformedOrTruncatedFrames(t *testing.T) {
	t.Run("mysql declared length mismatch", func(t *testing.T) {
		b := mysqlQuery("SELECT * FROM users")
		b[0]--
		if _, ok := Parse("mysql", b); ok {
			t.Fatal("accepted MySQL packet whose declared size omits bytes")
		}
	})
	t.Run("postgres declared length mismatch", func(t *testing.T) {
		q := []byte("SELECT * FROM users\x00")
		b := make([]byte, 5, 5+len(q))
		b[0] = 'Q'
		binary.BigEndian.PutUint32(b[1:5], uint32(4+len(q)+1))
		b = append(b, q...)
		if _, ok := Parse("postgres", b); ok {
			t.Fatal("accepted truncated PostgreSQL query frame")
		}
	})
	t.Run("oversized", func(t *testing.T) {
		b := make([]byte, MaxMessageBytes+1)
		if _, ok := Parse("redis", b); ok {
			t.Fatal("accepted oversized protocol input")
		}
	})
	t.Run("concatenated Redis requests", func(t *testing.T) {
		if _, ok := Parse("redis", []byte("PING\r\nPING\r\n")); ok {
			t.Fatal("classified concatenated inline requests as one operation")
		}
	})
}

func TestRedisAuthDoesNotExposeCredentialAsObject(t *testing.T) {
	for _, input := range []string{"AUTH supersecret\r\n", "*2\r\n$4\r\nAUTH\r\n$11\r\nsupersecret\r\n"} {
		result, ok := Parse("redis", []byte(input))
		if !ok || result.Verb != "AUTH" {
			t.Fatalf("AUTH command not classified: %+v ok=%v", result, ok)
		}
		if result.Object != "" {
			t.Fatalf("authentication credential leaked as object: %+v", result)
		}
	}
}

func TestRedisRESPRequiresCompleteSingleFrame(t *testing.T) {
	valid := []byte("*2\r\n$3\r\nGET\r\n$11\r\nsession:abc\r\n")
	if _, ok := Parse("redis", valid); !ok {
		t.Fatal("valid RESP frame rejected")
	}
	for _, input := range [][]byte{
		[]byte("*2\r\n$3\r\nGET\r\n$11\r\nsession:abc"),
		append(append([]byte(nil), valid...), []byte("PING\r\n")...),
		[]byte("*999999999999999999999\r\n"),
		[]byte("*2\r\n$3\r\nGET\r\n$8\r\nsession:abc\r\n"),
	} {
		if _, ok := Parse("redis", input); ok {
			t.Fatalf("accepted malformed or concatenated RESP frame %q", input)
		}
	}
}
