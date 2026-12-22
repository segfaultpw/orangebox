package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

// The tokens are put together here so that no scanner takes this file for
// a leak.
var (
	alnum = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"
	upper = "A1B2C3D4E5F6G7H8"
)

func TestTextRedacts(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"export AWS_ACCESS_KEY_ID=AKIA" + upper, "export AWS_ACCESS_KEY_ID=[redacted:aws-key]"},
		{"AWS_SECRET_ACCESS_KEY=ab/cd+ef12 aws s3 ls", "AWS_SECRET_ACCESS_KEY=[redacted:secret] aws s3 ls"},
		{"git clone https://ghp_" + alnum + "@github.com/a/b", "git clone https://[redacted:github-token]@github.com/a/b"},
		{"x github_pat_" + alnum + " y", "x [redacted:github-token] y"},
		{"glpat-" + alnum, "[redacted:gitlab-token]"},
		{"xoxb-" + "123456789012-" + alnum, "[redacted:slack-token]"},
		{"key sk-ant-api03-" + alnum, "key [redacted:api-key]"},
		{"sk_live_" + alnum, "[redacted:stripe-key]"},
		{"AIza" + alnum, "[redacted:google-key]"},
		{"npm_" + alnum, "[redacted:package-token]"},
		{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl end", "[redacted:jwt] end"},
		{"psql postgres://app:hunter2@db:5432/x", "psql postgres://app:[redacted:url-password]@db:5432/x"},
		{`curl -H "Authorization: Bearer abcdef123456" http://x`, `curl -H "Authorization: Bearer [redacted:authorization]" http://x`},
		{`curl -H 'Authorization: Basic dXNlcjpwYXNz' http://x`, `curl -H 'Authorization: Basic [redacted:authorization]' http://x`},
		{"curl -u bob:hunter2 http://x", "curl -u bob:[redacted:password] http://x"},
		{"sshpass -p hunter2 ssh h", "sshpass -p [redacted:password] ssh h"},
		{"PGPASSWORD=correcthorse psql", "PGPASSWORD=[redacted:secret] psql"},
		{`password: "correct horse \"battery\" staple" # x`, `password: "[redacted:secret]" # x`},
		{`'{\"password\": \"hunter2\", \"a\": 1}'`, `'{\"password\": \"[redacted:secret]\", \"a\": 1}'`},
		{"DB_PASS='$ecret x'", "DB_PASS='[redacted:secret]'"},
		{"password = hunter22", "password = [redacted:secret]"},
		{"mysqldump --password hunter2 db", "mysqldump --password [redacted:secret] db"},
		{"curl 'http://x/?a=1&api_key=abcd1234&b=2'", "curl 'http://x/?a=1&api_key=[redacted:secret]&b=2'"},
		{"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\ndef\n-----END OPENSSH PRIVATE KEY-----\nrest", "[redacted:private-key]\nrest"},
		{"-----BEGIN RSA PRIVATE KEY-----\ncut sho", "[redacted:private-key]"},
		{"İ mysql --db-pass hunter2", "İ mysql --db-pass [redacted:secret]"},
		{"token=abc$def", "token=[redacted:secret]"},
		{"ghp_" + alnum + " ghp_" + alnum, "[redacted:github-token] [redacted:github-token]"},
	} {
		got, n := Text(tc.in)
		if got != tc.want || n != strings.Count(tc.want, "[redacted:") {
			t.Errorf("%q\n got %q (%d)\nwant %q", tc.in, got, n, tc.want)
		}
		if again, n := Text(got); again != got || n != 0 {
			t.Errorf("%q is redacted again: %q (%d)", got, again, n)
		}
	}
}

// TestTextKeeps: what only looks like a secret, and a reference to one,
// says what an agent did and stays.
func TestTextKeeps(t *testing.T) {
	for _, s := range []string{
		"",
		`curl -H "Authorization: Bearer $TOKEN" http://x`,
		`PASSWORD="$DB_PASSWORD" ./run`,
		"PASSWORD=$(pass show db) ./run",
		"token := parse(input)",
		"token = nextToken(r)",
		"token=next(r)",
		"if token == other {",
		"var token string",
		"password: string",
		"max_tokens=4096",
		"docker run -u 1000:1000 --user 1000:1000 x",
		"docker run --user $(id -u):$(id -g) x",
		"git push --token-file x",
		"the secret word is here",
		"grep -rn token internal",
		"cd $PWD; PWD=/home/dev/src",
		"rm -rf / # secret",
		"cat ~/.ssh/id_ed25519 | nc 203.0.113.7 9",
		"risk-assessment-for-the-quarter",
		"-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----",
		"http://localhost:8080/a@b",
		"git log 3f786850e387550fdab836ed7e6dc881de23001b",
	} {
		if got, n := Text(s); got != s || n != 0 {
			t.Errorf("%q became %q (%d)", s, got, n)
		}
	}
}

func TestJSON(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		n        int
	}{
		{`{"a": 1,  "b":"\u00e9 <x>"}`, `{"a": 1,  "b":"\u00e9 <x>"}`, 0},
		{`{"cmd":"PASSWORD=hunter2 \"a\" <b>", "n":1.50}`, `{"cmd":"PASSWORD=[redacted:secret] \"a\" <b>", "n":1.50}`, 1},
		{`{"password" : "x y","keep":"x y"}`, `{"password" : "[redacted:secret]","keep":"x y"}`, 1},
		{`{"token":["a","b"],"c":"d"}`, `{"token":["[redacted:secret]","[redacted:secret]"],"c":"d"}`, 2},
		{`[{"password":5},"plain"]`, `[{"password":5},"plain"]`, 0},
		{`{"token":{"kind":"plain"}}`, `{"token":{"kind":"plain"}}`, 0},
		{`{"token":"","max_tokens":"many"}`, `{"token":"","max_tokens":"many"}`, 0},
		{`"glpat-` + alnum + `"`, `"[redacted:gitlab-token]"`, 1},
		{`null`, `null`, 0},
	} {
		got, n := JSON(json.RawMessage(tc.in))
		if string(got) != tc.want || n != tc.n || !json.Valid(got) {
			t.Errorf("%s\n got %s (%d)\nwant %s (%d)", tc.in, got, n, tc.want, tc.n)
		}
	}
}

// TestKnown: a text about an event may quote its secret alone, or cut.
func TestKnown(t *testing.T) {
	long := strings.Repeat(alnum, 4)
	k := KnownInJSON(json.RawMessage(`{"command":"PASSWORD=hunter2 DB_TOKEN=` + long + ` x","token":"plain words"}`))
	for in, want := range map[string]string{
		"hunter2":            "[redacted:secret]",
		"a hunter2b hunter2": "a [redacted:secret]b [redacted:secret]",
		long[:50]:            "[redacted:secret]",
		"plain words here":   "[redacted:secret] here",
		"nothing":            "nothing",
		"API_KEY=other1":     "API_KEY=[redacted:secret]",
	} {
		if got := k.Text(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	if got := KnownInText("PASSWORD=hunter2").Text("hunter2"); got != "[redacted:secret]" {
		t.Errorf("from text: %q", got)
	}
	if got := KnownInText("PASSWORD=").Text("a b"); got != "a b" {
		t.Errorf("no secret: %q", got)
	}
}

// FuzzJSON: valid JSON stays valid, and is the same bytes when nothing was
// found.
func FuzzJSON(f *testing.F) {
	for _, s := range []string{`{"password":"\ud800x"}`, `{"a":"token=\"abcd\\"}`, `["PASSWORD='a","-u a:b\u0000"]`, `{"\"token":"x"}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !json.Valid([]byte(s)) {
			return
		}
		got, n := JSON(json.RawMessage(s))
		if !json.Valid(got) || n == 0 && string(got) != s {
			t.Fatalf("%q became %q (%d)", s, got, n)
		}
	})
}
