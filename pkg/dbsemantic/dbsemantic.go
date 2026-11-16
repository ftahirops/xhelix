// Package dbsemantic is the coarse database/cache semantic adapter (SP-3 core).
// Given the first application-layer bytes of a connection to a backing store,
// it extracts a COARSE (engine, verb, object) triple — e.g. mysql/SELECT/wp_posts,
// redis/GET/session:, postgres/UPDATE/users — WITHOUT a full SQL proxy or a
// full protocol implementation. This lifts a cross-app edge's fidelity from
// "php-fpm → mysql (coarse)" toward "php-fpm → mysql SELECT wp_posts".
//
// Honest kernel-limit boundary: this is COARSE by construction. It reads the
// leading bytes of one packet, recognises the verb, and best-effort extracts a
// single object name (table / key prefix). It does not parse full SQL, does not
// see prepared-statement parameters, and does not claim table-level truth for
// multi-statement or binary-protocol traffic.
package dbsemantic

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// MaxMessageBytes is deliberately aligned with the eBPF decoder's maximum
// copied database payload. Larger or truncated messages are left unclassified;
// parsing a prefix as a complete operation would create misleading evidence.
const MaxMessageBytes = 192

// MaxFingerprintSQLBytes bounds SQL supplied directly by an in-process
// runtime adapter. This is larger than packet captures, but still caps parser
// work and excludes huge statements from shape-level statistics.
const MaxFingerprintSQLBytes = 16 << 10

// Result is the coarse semantic classification of a DB/cache request.
type Result struct {
	Engine           string // "mysql" | "postgres" | "redis"
	Verb             string // SELECT/INSERT/UPDATE/DELETE/... | GET/SET/DEL/... (upper-case)
	Object           string // table (SQL) or key prefix (redis); "" if not extractable
	QueryFingerprint string // normalized SQL SHA-256; empty when safe normalization is unavailable
}

// EngineForPort maps a well-known backing-store port to its engine, so the
// caller can pick the right parser. "" when the port is not a known store.
func EngineForPort(port string) string {
	switch port {
	case "3306":
		return "mysql"
	case "5432":
		return "postgres"
	case "6379":
		return "redis"
	}
	return ""
}

// Parse classifies the leading request bytes for the given engine. Returns
// (Result, true) when a verb was recognised; (_, false) otherwise (handshake,
// binary/prepared traffic, or an unrecognised opcode).
func Parse(engine string, b []byte) (Result, bool) {
	if len(b) == 0 || len(b) > MaxMessageBytes {
		return Result{}, false
	}
	switch engine {
	case "mysql":
		return parseMySQL(b)
	case "postgres":
		return parsePostgres(b)
	case "redis":
		return parseRedis(b)
	}
	return Result{}, false
}

// parseMySQL reads a MySQL client packet: [len:3][seq:1][cmd:1][payload...].
// cmd 0x03 = COM_QUERY, followed by the SQL text.
func parseMySQL(b []byte) (Result, bool) {
	if len(b) < 6 || b[4] != 0x03 { // 0x03 = COM_QUERY
		return Result{}, false
	}
	payloadLen := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	if payloadLen < 1 || payloadLen+4 != len(b) {
		return Result{}, false
	}
	sql := string(b[5 : 4+payloadLen])
	verb, obj := sqlVerbAndObject(sql)
	if verb == "" {
		return Result{}, false
	}
	return Result{Engine: "mysql", Verb: verb, Object: obj, QueryFingerprint: normalizedSQLFingerprint(sql)}, true
}

// parsePostgres reads a Postgres simple-query message: 'Q' [len:4] [sql...\0].
func parsePostgres(b []byte) (Result, bool) {
	if len(b) < 6 || b[0] != 'Q' { // 'Q' = simple Query
		return Result{}, false
	}
	messageLen := int(b[1])<<24 | int(b[2])<<16 | int(b[3])<<8 | int(b[4])
	if messageLen < 5 || messageLen+1 != len(b) || b[len(b)-1] != 0 {
		return Result{}, false
	}
	sqlBytes := b[5 : len(b)-1]
	if strings.IndexByte(string(sqlBytes), 0) >= 0 {
		return Result{}, false
	}
	verb, obj := sqlVerbAndObject(string(sqlBytes))
	if verb == "" {
		return Result{}, false
	}
	return Result{Engine: "postgres", Verb: verb, Object: obj, QueryFingerprint: normalizedSQLFingerprint(string(sqlBytes))}, true
}

// normalizedSQLFingerprint hashes a bounded canonical token stream. String
// and numeric literals and bind values are replaced before hashing, so this
// feature can correlate query shapes without retaining query values. It is a
// coarse packet-derived fingerprint, not a database audit identity.
func normalizedSQLFingerprint(sql string) string {
	return fingerprintSQL(sql, MaxMessageBytes, "sql1:")
}

// StatementShape returns a lowercase SHA-256 digest of normalized SQL tokens,
// or an empty string when the statement is oversized, malformed, ambiguous,
// or unsupported. Literal and bind values are removed before hashing.
func StatementShape(sql string) string {
	return fingerprintSQL(sql, MaxFingerprintSQLBytes, "")
}

func fingerprintSQL(sql string, maxBytes int, prefix string) string {
	normalized, ok := normalizeSQL(sql, maxBytes)
	if !ok || normalized == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(normalized))
	return prefix + hex.EncodeToString(digest[:])
}

func normalizeSQL(sql string, maxBytes int) (string, bool) {
	if len(sql) == 0 || len(sql) > maxBytes {
		return "", false
	}
	var out strings.Builder
	out.Grow(len(sql))
	write := func(token string) {
		if out.Len() > 0 {
			out.WriteByte(' ')
		}
		out.WriteString(token)
	}
	for i := 0; i < len(sql); {
		c := sql[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' {
			i++
			continue
		}
		if c < 0x20 || c == 0x7f {
			return "", false
		}
		if c == '-' && i+1 < len(sql) && sql[i+1] == '-' || c == '#' {
			return "", false // dialect-specific line-comment rules are ambiguous here
		}
		if c == '/' && i+1 < len(sql) && sql[i+1] == '*' {
			if i+2 < len(sql) && (sql[i+2] == '!' || sql[i+2] == '+') {
				return "", false // executable MySQL comments and optimizer hints
			}
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				return "", false
			}
			if strings.Contains(sql[i+2:i+2+end], "/*") {
				return "", false // nested comments are dialect-dependent
			}
			i += end + 4
			continue
		}
		if c == '\'' {
			i++
			closed := false
			for i < len(sql) {
				if sql[i] == '\\' {
					return "", false // SQL mode changes backslash-escape semantics
				}
				if sql[i] == '\'' {
					if i+1 < len(sql) && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", false
			}
			write("?s")
			continue
		}
		if c == '$' && i+1 < len(sql) && (sql[i+1] == '$' || isSQLWordStart(sql[i+1])) {
			j := i + 1
			if sql[j] != '$' {
				j++
				for j < len(sql) && (isSQLWordStart(sql[j]) || isSQLDigit(sql[j])) {
					j++
				}
			}
			if j < len(sql) && sql[j] == '$' {
				delimiter := sql[i : j+1]
				end := strings.Index(sql[j+1:], delimiter)
				if end < 0 {
					return "", false
				}
				i = j + 1 + end + len(delimiter)
				write("?s")
				continue
			}
		}
		if c == '`' || c == '"' {
			quote := c
			start := i
			i++
			closed := false
			for i < len(sql) {
				if sql[i] == quote {
					if i+1 < len(sql) && sql[i+1] == quote {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", false
			}
			write(sql[start:i])
			continue
		}
		if isSQLDigit(c) || c == '.' && i+1 < len(sql) && isSQLDigit(sql[i+1]) {
			if c == '0' && i+2 < len(sql) && (sql[i+1] == 'x' || sql[i+1] == 'X') && isSQLHex(sql[i+2]) {
				i += 3
				for i < len(sql) && isSQLHex(sql[i]) {
					i++
				}
				write("?n")
				continue
			}
			i++
			for i < len(sql) && (isSQLDigit(sql[i]) || sql[i] == '.' || sql[i] == 'e' || sql[i] == 'E' || sql[i] == '+' || sql[i] == '-') {
				if (sql[i] == '+' || sql[i] == '-') && sql[i-1] != 'e' && sql[i-1] != 'E' {
					break
				}
				i++
			}
			write("?n")
			continue
		}
		if c == '?' || c == '$' && i+1 < len(sql) && isSQLDigit(sql[i+1]) {
			i++
			if c == '$' {
				for i < len(sql) && isSQLDigit(sql[i]) {
					i++
				}
			}
			write("?p")
			continue
		}
		if isSQLWord(c) {
			start := i
			for i < len(sql) && isSQLWord(sql[i]) {
				i++
			}
			word := sql[start:i]
			if strings.EqualFold(word, "true") || strings.EqualFold(word, "false") {
				write("?b")
				continue
			}
			if isSQLKeyword(word) {
				word = strings.ToLower(word)
			}
			write(word)
			continue
		}
		if c == ';' {
			if strings.TrimSpace(sql[i+1:]) != "" {
				return "", false
			}
			break
		}
		if c == ':' && i+1 < len(sql) && sql[i+1] != ':' && isSQLWordStart(sql[i+1]) {
			i += 2
			for i < len(sql) && isSQLWord(sql[i]) {
				i++
			}
			write("?p")
			continue
		}
		// Keep punctuation and operators as tokens; this preserves query
		// shape while whitespace and literal spelling are normalized.
		write(string(c))
		i++
	}
	return out.String(), true
}

func isSQLDigit(c byte) bool { return c >= '0' && c <= '9' }

func isSQLHex(c byte) bool {
	return isSQLDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isSQLWordStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isSQLWord(c byte) bool { return isSQLWordStart(c) || isSQLDigit(c) || c == '$' }

func isSQLKeyword(word string) bool {
	switch strings.ToUpper(word) {
	case "SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER", "TRUNCATE", "GRANT", "SET", "SHOW", "CALL", "FROM", "WHERE", "AND", "OR", "NOT", "IN", "IS", "NULL", "LIKE", "ILIKE", "BETWEEN", "AS", "DISTINCT", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "CROSS", "ON", "USING", "GROUP", "BY", "ORDER", "HAVING", "LIMIT", "OFFSET", "UNION", "ALL", "EXCEPT", "INTERSECT", "WITH", "RECURSIVE", "VALUES", "INTO", "TABLE", "RETURNING", "ASC", "DESC", "CASE", "WHEN", "THEN", "ELSE", "END", "EXISTS", "PRIMARY", "KEY", "INDEX", "FOR", "OF", "LOCK", "SHARE", "BEGIN", "COMMIT", "ROLLBACK", "EXPLAIN", "ANALYZE", "TEMP", "TEMPORARY", "VIEW", "DATABASE", "SCHEMA", "DEFAULT", "CONFLICT", "DO", "NOTHING", "CONSTRAINT", "REFERENCES", "CASCADE":
		return true
	default:
		return false
	}
}

// parseRedis reads a RESP array command: *N\r\n$len\r\nCMD\r\n$len\r\nkey\r\n...
// Inline commands ("GET foo\r\n") are also handled.
func parseRedis(b []byte) (Result, bool) {
	tokens, ok := redisArgs(b)
	if !ok || len(tokens) == 0 {
		return Result{}, false
	}
	cmd := strings.ToUpper(tokens[0])
	if !isRedisCommand(cmd) {
		return Result{}, false
	}
	obj := ""
	// Never copy authentication material, selected DB numbers, or script text
	// into behavioral features. Some commands expose their first key only; the
	// result remains coarse and must not be read as a complete key set.
	switch cmd {
	case "AUTH", "SELECT", "PING", "FLUSHDB", "FLUSHALL", "SCAN":
	case "EVAL", "EVALSHA": // token 1 is script/SHA; key positions need numkeys parsing.
	default:
		if len(tokens) > 1 && safeObjectToken(tokens[1]) {
			obj = keyPrefix(tokens[1])
		}
	}
	return Result{Engine: "redis", Verb: cmd, Object: obj}, true
}

func redisArgs(b []byte) ([]string, bool) {
	if len(b) == 0 || len(b) > MaxMessageBytes {
		return nil, false
	}
	if b[0] != '*' {
		// RESP inline commands are a single CRLF-terminated line. Reject
		// embedded lines instead of tokenizing a concatenated command prefix.
		if len(b) < 3 || b[len(b)-2] != '\r' || b[len(b)-1] != '\n' || strings.Contains(string(b[:len(b)-2]), "\r") || strings.Contains(string(b[:len(b)-2]), "\n") {
			return nil, false
		}
		args := strings.Fields(string(b[:len(b)-2]))
		for _, arg := range args {
			if !safeObjectToken(arg) {
				return nil, false
			}
		}
		return args, len(args) > 0
	}

	readLine := func(pos *int) ([]byte, bool) {
		if *pos >= len(b) {
			return nil, false
		}
		rel := strings.Index(string(b[*pos:]), "\r\n")
		if rel < 0 {
			return nil, false
		}
		line := b[*pos : *pos+rel]
		*pos += rel + 2
		return line, true
	}
	pos := 1
	header, ok := readLine(&pos)
	if !ok {
		return nil, false
	}
	count, err := strconv.Atoi(string(header))
	if err != nil || count < 1 || count > 32 {
		return nil, false
	}
	args := make([]string, 0, count)
	for i := 0; i < count; i++ {
		bulk, ok := readLine(&pos)
		if !ok || len(bulk) < 2 || bulk[0] != '$' {
			return nil, false
		}
		n, err := strconv.Atoi(string(bulk[1:]))
		if err != nil || n < 0 || n > MaxMessageBytes || n > len(b)-pos-2 {
			return nil, false
		}
		arg := b[pos : pos+n]
		pos += n
		if pos+2 > len(b) || b[pos] != '\r' || b[pos+1] != '\n' {
			return nil, false
		}
		pos += 2
		args = append(args, string(arg))
	}
	if pos != len(b) {
		return nil, false
	}
	return args, true
}

func safeObjectToken(s string) bool {
	if s == "" || len(s) > MaxMessageBytes {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

var sqlVerbs = map[string]bool{
	"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true,
	"REPLACE": true, "CREATE": true, "DROP": true, "ALTER": true,
	"TRUNCATE": true, "GRANT": true, "SET": true, "SHOW": true, "CALL": true,
}

// sqlVerbAndObject extracts the leading verb and a best-effort object (table)
// name from a SQL string. Coarse: it finds the token after FROM/INTO/UPDATE/
// TABLE, stripping backticks/quotes and schema qualifiers.
func sqlVerbAndObject(sql string) (verb, object string) {
	fields := strings.Fields(sql)
	if len(fields) == 0 {
		return "", ""
	}
	verb = strings.ToUpper(strings.TrimLeft(fields[0], "(/*"))
	if !sqlVerbs[verb] {
		return "", ""
	}
	for i := 0; i < len(fields)-1; i++ {
		switch strings.ToUpper(fields[i]) {
		case "FROM", "INTO", "UPDATE", "TABLE":
			object = normalizeTable(fields[i+1])
			return verb, object
		}
	}
	return verb, ""
}

func normalizeTable(t string) string {
	if i := strings.LastIndexByte(t, '.'); i >= 0 { // strip schema qualifier first
		t = t[i+1:]
	}
	return strings.Trim(t, "`\"'();")
}

// keyPrefix returns a coarse redis key prefix (up to the first ':' separator),
// so per-key cardinality does not explode the topology (session:abc → session:).
func keyPrefix(key string) string {
	if i := strings.IndexByte(key, ':'); i >= 0 {
		return key[:i+1]
	}
	return key
}

func isRedisCommand(c string) bool {
	switch c {
	case "GET", "SET", "SETEX", "SETNX", "DEL", "EXISTS", "EXPIRE", "TTL",
		"INCR", "DECR", "HGET", "HSET", "HGETALL", "HDEL", "LPUSH", "RPUSH",
		"LPOP", "RPOP", "LRANGE", "SADD", "SREM", "SMEMBERS", "ZADD", "ZRANGE",
		"MGET", "MSET", "KEYS", "SCAN", "AUTH", "SELECT", "PING", "SUBSCRIBE",
		"PUBLISH", "EVAL", "FLUSHDB", "FLUSHALL":
		return true
	}
	return false
}
