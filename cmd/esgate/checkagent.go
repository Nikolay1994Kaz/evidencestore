package main

// esgate check-agent — умеет ли модель работать с инструментами (internal/agentcheck,
// DECISIONS, п. 157). Зовёт её установщик чата, когда подключает базы, и администратор,
// когда выбирает модель помощнику: ответ — словами, код 0 — годится, 3 — сбивается,
// 4 — инструментов не вызывает, 1 — проверить не вышло.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/agentcheck"
)

const checkAgentUsage = `esgate check-agent — can this model work with tools: find a record, change it, take a refusal

  esgate check-agent -url https://gate.office.example:8443/local -model qwen3:8b [-ca office-ca.crt] [-connect 127.0.0.1]
                     [-token FILE] [-key FILE] [-header "Name: value"]… [-runs 3] [-within 5m] [-language en|ru] [-system FILE]

The model gets training tools that go nowhere and five tasks, each several
times: find a record and change it, take three steps in a row, correct a call
the tool answers with an error, stop at a refusal and say so, and say that
there is no such record. The requests are those that Open WebUI sends for an
assistant with tools (Function Calling: Native).

It takes 15 tasks of 2 to 5 requests each. With a model of the cloud they cost
what such requests cost, and through the gateway they are in the journal and
count toward the limit of the person they go under.

The exit code: 0 the model fits, 3 it slips (the output says at what), 4 it
does not call tools, 1 it could not be checked.
`

// checkAgentCmd выполняет esgate check-agent; код выхода — выше.
func checkAgentCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("esgate check-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, checkAgentUsage); fs.PrintDefaults() }
	addr := fs.String("url", "", "the API of the model as the chat calls it, up to /chat/completions: a route of the gateway, such as https://gate.office.example:8443/local")
	model := fs.String("model", "", "the model, by the name the API lists")
	ca := fs.String("ca", "", "the CA certificate (PEM) that issued the gateway's certificate")
	connect := fs.String("connect", "", "the address to connect to in place of the one the name in -url leads to, such as 127.0.0.1: the gateway takes the token of a service only from the addresses on its from list")
	token := fs.String("token", "", "a file with the token for the gateway (one line): it goes into the header x-es-token")
	key := fs.String("key", "", "a file with the key of the model's API (one line): it goes into Authorization")
	header := http.Header{}
	fs.Func("header", `one more header, as "Name: value"; give it once for each`, func(s string) error {
		k, v, ok := strings.Cut(s, ":")
		if k = strings.TrimSpace(k); !ok || k == "" || strings.ContainsAny(k, " \t") {
			return errors.New(`write it as "Name: value"`)
		}
		header.Add(textproto.CanonicalMIMEHeaderKey(k), strings.TrimSpace(v))
		return nil
	})
	runs := fs.Int("runs", agentcheck.DefaultRuns, "how many times each task is done: one good run proves nothing")
	within := fs.Duration("within", agentcheck.DefaultWithin, "how long all of it may take; what is done by then is judged")
	language := fs.String("language", "en", "the language of the tasks: en or ru")
	system := fs.String("system", "", "a file with the words the assistant works with (its system prompt)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "esgate check-agent: unexpected %q\n", fs.Arg(0))
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 1 }
	u, err := url.Parse(*addr)
	switch {
	case *addr == "" || *model == "":
		return fail(errors.New("-url and -model are required"))
	case err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "":
		return fail(fmt.Errorf("-url %q: an address such as https://gate.office.example:8443/local", *addr))
	case *runs < 1 || *runs > 100:
		return fail(fmt.Errorf("-runs %d: 1 to 100", *runs))
	case *within <= 0:
		return fail(fmt.Errorf("-within %s: longer than that", *within))
	case *language != "en" && *language != "ru":
		return fail(fmt.Errorf("-language %q: en or ru", *language))
	case *connect != "" && net.ParseIP(*connect) == nil:
		return fail(fmt.Errorf("-connect %q: an address without a port, such as 127.0.0.1", *connect))
	}
	for name, file := range map[string]string{"X-Es-Token": *token, "Authorization": *key} {
		if file == "" {
			continue
		}
		v, err := oneLine(file)
		if err != nil {
			return fail(err)
		}
		if name == "Authorization" {
			v = "Bearer " + v
		}
		header.Set(name, v)
	}
	words := ""
	if *system != "" {
		raw, err := os.ReadFile(*system)
		if err != nil {
			return fail(err)
		}
		words = strings.TrimSpace(string(raw))
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		if err != nil {
			return fail(err)
		}
		if tc.RootCAs = x509.NewCertPool(); !tc.RootCAs.AppendCertsFromPEM(pem) {
			return fail(fmt.Errorf("%s: no certificate in it", *ca))
		}
	}
	// Прокси из окружения сюда не относится: шлюз и модель — внутри офиса, а токен
	// службы не должен уйти к прокси.
	dial := (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if _, port, err := net.SplitHostPort(addr); err == nil && *connect != "" {
			addr = net.JoinHostPort(*connect, port)
		}
		return dial(ctx, network, addr)
	}}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	began := time.Now()
	r, err := agentcheck.Run(ctx, agentcheck.Options{Ask: (&agentcheck.Client{URL: *addr, Model: *model, Header: header, HTTP: hc}).Ask,
		Runs: *runs, Within: *within, System: words, Language: *language})
	if err != nil {
		return fail(err)
	}
	r.Print(stdout, *model)
	if r.Verdict != agentcheck.Unknown {
		fmt.Fprintf(stderr, "it took %s\n", time.Since(began).Round(time.Second))
	}
	switch r.Verdict {
	case agentcheck.Fits:
		return 0
	case agentcheck.Slips:
		return 3
	case agentcheck.NoTools:
		return 4
	}
	return 1
}

// oneLine — единственная строка файла с ключом или токеном.
func oneLine(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("%s: one line without spaces is expected", path)
	}
	return s, nil
}
