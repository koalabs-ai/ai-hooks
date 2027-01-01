package redact

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestBase64Secret(t *testing.T) {
	key := "AKIA" + "Q7RTZ2MXNB4KLPWD"
	env := "HOST=db\nAWS_ACCESS_KEY_ID=" + key + "\nNAME=" + strings.Repeat("plain text ", 12) + "\n"
	std := base64.StdEncoding.EncodeToString([]byte(env))
	var wrap strings.Builder
	for i := 0; i < len(std); i += 76 {
		wrap.WriteString(std[i:min(i+76, len(std))] + "\n")
	}
	for name, in := range map[string]string{
		"padded":   "x: " + std + " end",
		"url-safe": "x: " + base64.RawURLEncoding.EncodeToString([]byte(env)) + " end",
		"wrapped":  "before\n" + wrap.String() + "after\n",
		"crlf":     "before\r\n" + strings.ReplaceAll(wrap.String(), "\n", "\r\n") + "after\r\n",
	} {
		out, n := RedactReport(in, nil)
		if n["base64-secret"] != 1 || strings.Contains(out, std[:40]) || strings.Contains(out, std[len(std)-20:]) {
			t.Errorf("%s: %v %q", name, n, out)
		}
		if name == "wrapped" && !(strings.HasPrefix(out, "before\n<RED") && strings.HasSuffix(out, ">\nafter\n")) {
			t.Errorf("text around the run changed: %q", out)
		}
	}
}

func TestBase64OtherTextIsUntouched(t *testing.T) {
	for _, in := range []string{
		base64.StdEncoding.EncodeToString([]byte("password" + " = form.password.value; // login form")),
		base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', 1, 2, 3, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 0}),
		"/usr/share/doc/some/very/long/path/that/looks/like/base64/characters",
	} {
		if out, n := RedactReport(in, nil); out != in {
			t.Errorf("changed %q: %v", in, n)
		}
	}
}

func TestBase64NextToOtherLines(t *testing.T) {
	key := "AKIA" + "Q7RTZ2MXNB4KLPWD"
	b := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	pad := func(n int) string { // text whose base64 is exactly n characters, no padding
		s := "AWS_ACCESS_KEY_ID=" + key + "\n"
		return b(s + strings.Repeat("x", n/4*3-len(s)))
	}
	for name, c := range map[string]struct {
		in    string
		found int
		keep  string
	}{
		"padded, then a word": {b("HOST=db\nAWS_ACCESS_KEY_ID="+key+"\nA=1\n") + "\ndone\n", 1, "\ndone\n"},
		"two in a row":        {b("id "+key+" a") + "\n" + b("id "+key+" bb") + "\n", 2, "\n"},
		"64, then a word":     {pad(64) + "\ndone\n", 1, "\ndone\n"},
		"76, then a word":     {pad(76) + "\ndone\n", 1, "\ndone\n"},
		"76, then OK":         {pad(76) + "\nOK\nnext\n", 1, "\nOK\nnext\n"},
		"76, then Type":       {pad(76) + "\nType\nnext\n", 1, "\nType\nnext\n"},
		"96, then a word":     {pad(96) + "\ndone\n", 1, "\ndone\n"},
		"accents":             {b("# Configuración de producción, año y señal\nAWS_ACCESS_KEY_ID="+key+"\n") + "\n", 1, "\n"},
	} {
		out, n := RedactReport(c.in, nil)
		if n["base64-secret"] != c.found || !strings.HasSuffix(out, c.keep) {
			t.Errorf("%s: %v %q", name, n, out)
		}
	}
}

func TestBase64WorkIsBounded(t *testing.T) {
	big := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("an ordinary line of text\n", 40000))) // 1.3 MB each
	in := big + " " + big + " " + big + " " + big + " AKIA" + "Q7RTZ2MXNB4KLPWD"
	out, n := RedactReport(in, nil)
	if n["aws-access-key"] != 1 || !strings.HasPrefix(out, big) {
		t.Errorf("%v", n)
	}
}

func TestWrappedBase64AnyWidthAndOffset(t *testing.T) {
	key := "AKIA" + "Q7RTZ2MXNB4KLPWD"
	for _, width := range []int{60, 64, 72, 76, 100} {
		for off := 0; off < 40; off++ {
			std := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 30+off) + "\nAWS_ACCESS_KEY_ID=" + key + "\n" + strings.Repeat("more text ", 9)))
			var w strings.Builder
			for i := 0; i < len(std); i += width {
				w.WriteString(std[i:min(i+width, len(std))] + "\n")
			}
			if _, n := RedactReport(w.String(), nil); n["base64-secret"] == 0 {
				t.Errorf("width %d, offset %d: missed", width, off)
			}
		}
	}
}

func TestBudgetIsSharedBetweenPieces(t *testing.T) {
	budget := 100
	s := base64.StdEncoding.EncodeToString([]byte("id AKIA" + "Q7RTZ2MXNB4KLPWD" + " and some more text to fill"))
	_, first := RedactBudget(s, nil, &budget)
	_, second := RedactBudget(s, nil, &budget)
	if first == nil || second != nil {
		t.Errorf("first %v, second %v, budget left %d", first, second, budget)
	}
}
