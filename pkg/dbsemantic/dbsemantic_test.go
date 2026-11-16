package dbsemantic

import (
	"encoding/binary"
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
