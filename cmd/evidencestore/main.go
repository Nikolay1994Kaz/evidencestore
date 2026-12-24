// Command evidencestore — хранилище улик: сервер и команды оператора.
//
//	evidencestore init     -config C           завести хранилище (кейринг, ключ подписи)
//	evidencestore serve    -config C           принимать улики
//	evidencestore dev-pki  -out DIR -source N…  учебный УЦ и сертификаты для стенда
//	evidencestore dev-setup -dir DIR [-source N] [-log F] [-port P]  учебная установка в одном каталоге
//	evidencestore docker init|add-source …     установка в Docker: хранилище и архивы сборщиков
//	evidencestore status   -config C           сводка
//	evidencestore stamp    -config C           заверить голову цепи у TSA сейчас
//	evidencestore proof    -config C -source S -seq N [-dek] [-show-label] [-to-head H] [-out F]
//	evidencestore statement -config C          подписанная голова цепи (контрольная точка)
//	evidencestore tsa-root -config C -out F    корень встроенной демо-TSA
//	evidencestore keys list|due|deactivate|schedule|cancel|complete|destroy-orphan-roots -config C …
//	evidencestore restore  -config C -from URL -store-key KEY [-copy-key F]  журнал и цепь из копии
//	evidencestore exclude  -config C [-positions P -by NAME]  запуск без записей, которые не те, что под листьями
//
// Команды оператора ходят в работающий сервер через unix-сокет админки:
// у кейринга и цепи один писатель.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pki"
	"github.com/Nikolay1994Kaz/evidencestore/internal/server"
	"github.com/Nikolay1994Kaz/evidencestore/internal/ship"
	"github.com/Nikolay1994Kaz/evidencestore/internal/store"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "serve":
		err = cmdServe(args)
	case "dev-pki":
		err = cmdDevPKI(args)
	case "dev-setup":
		err = cmdDevSetup(args)
	case "docker":
		err = cmdDocker(args)
	case "host":
		err = cmdHost(args)
	case "status":
		err = adminGet(args, "/admin/status", nil)
	case "statement":
		err = adminGet(args, "/admin/statement", nil)
	case "stamp":
		err = adminPost(args, "/admin/stamp", nil, nil)
	case "proof":
		err = cmdProof(args)
	case "tsa-root":
		err = cmdTSARoot(args)
	case "seal-statement":
		err = cmdSealStatement(args)
	case "keys":
		err = cmdKeys(args)
	case "sources":
		err = cmdSources(args)
	case "restore":
		err = cmdRestore(args)
	case "exclude":
		err = cmdExclude(args)
	case "version", "-version", "--version":
		fmt.Println(version.String("evidencestore"))
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `evidencestore — tamper-evident storage for audit records

Server:
  init      -config FILE                       create keyring, signing key (once)
  serve     -config FILE                       accept evidence over mTLS
  dev-pki   -out DIR -source NAME [-source …]  demo CA, server and collector certificates
  dev-setup -dir DIR [-source NAME] [-log FILE] [-port N]
                                               a demo store in a new or empty directory: certificates,
                                               store.json, init, store.pub, collector.json
  version                                      print the version and the commit it was built from

Docker (inside the store's container, deploy/docker/store/compose.yaml):
  docker init -host NAMES [-tsa digicert|nca|local]
                                               first start: a CA for collectors, the server certificate,
                                               store.json, init and store.pub in /etc/evidencestore
  docker add-source -name NAME [-file LOG] [-content-type T] [-retention-months N] [-server URL] [-image I]
                                               a collector: issues its certificate, pins it in store.json
                                               and writes its bundle (.tgz) to standard output

Without Docker (deploy/linux/install-store.sh calls these):
  host init -dir D -data D -roots D -backup D -mirror D -host NAMES [-listen ADDR] [-tsa digicert|nca|local] [-tsa-files D]
                                               the same set-up in directories of your choice; prints the
                                               store's public key
  host add-source -config FILE -name NAME -out DIR [-content-type T] [-gateway-key K] [-subject-field F] [-retention-months N]
                                               a source and its collector's certificate, DIR/NAME.crt and
                                               .key; a source that is there is kept

Operator (talks to the running server via its admin socket):
  status    -config FILE
  statement -config FILE                       signed chain head (checkpoint: links and tree root)
  stamp     -config FILE                       time-stamp the chain head now
  proof     -config FILE -source S -seq N [-dek] [-show-label] [-to-head H] [-out FILE]
                                               -to-head: the bundle reaches at least head H (one a witness saw)
  proof     -config FILE -source S -from T -to T [-dek] [-to-head H] [-out FILE]
                                               every record of S received in the window (RFC 3339 times),
                                               complete between two time-stamps, other sources unseen:
                                               for an auditor from outside
  proof     -config FILE -source S -subject V -from T -to T [-to-head H] [-out FILE]
                                               the same bundle, opening only the records of one subject
                                               (V: the value of the source's subject_field); the other
                                               records of the window stay closed
  proof     -config FILE -window -from T -to T [-source S -dek] [-to-head H] [-out FILE]
                                               every record of every source in the window: for an
                                               investigation inside the organization; -source S -dek
                                               attaches that source's records with their record keys
  tsa-root  -config FILE -out FILE             root certificate of the built-in demo TSA
  seal-statement -config FILE [-out FILE]      the statement your organization seals with its X.509
                                               certificate (openssl cms -sign -nodetach …) for seal.file:
                                               auditors then check the store key by the root of its CA
  keys list|due      -config FILE
  keys deactivate    -config FILE -scope S [-force]
  keys schedule      -config FILE -scope S -approve A -approve B [-wait 168h]
  keys cancel        -config FILE -scope S -approve A
  keys complete      -config FILE
  keys destroy-orphan-roots -config FILE       destroy keyring roots unknown to keyring.dat
                                               (shown in status; they keep destruction non-final)
  sources bind -config FILE -source S -epoch E bind the source to this collector installation:
                                               accept a reinstalled collector (its error names E);
                                               the previous installation is refused from then on

Disaster recovery:
  restore   -config FILE -from URL -store-key KEY [-copy-key FILE]
                                               rebuild evidence log and chain from the copy (its chunks open
                                               with copy.key from keys.backup_dir, or -copy-key);
            keyring.dat and sign.key come from keys.backup_dir (copy.key restore puts in place),
            roots from keys.roots_mirror_dir
  exclude   -config FILE                       list the evidence records that stop the start: on disk they
                                               are not the ones their chain leaves hold (changed, unreadable)
  exclude   -config FILE -positions P -by NAME start once without the records at positions P (as listed:
                                               17,42,100-180), with the store stopped; the chain records
                                               each exclusion, and later starts need no word
`)
}

func loadConfig(fs *flag.FlagSet, args []string) (*config.Config, error) {
	path := fs.String("config", "evidencestore.json", "config file")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return config.Load(*path)
}

func cmdInit(args []string) error {
	cfg, err := loadConfig(flag.NewFlagSet("init", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	pub, err := store.Init(cfg)
	if err != nil {
		return err
	}
	fmt.Printf("evidencestore initialised in %s\n", cfg.DataDir)
	fmt.Printf("store public key (pin it at auditors and collectors):\n%s\n", pub)
	return nil
}

func cmdServe(args []string) error {
	cfg, err := loadConfig(flag.NewFlagSet("serve", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	st, err := store.Open(cfg, store.Options{Logger: log})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runErr := server.New(cfg, st, log).Run(ctx)
	return errors.Join(runErr, st.Close())
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func cmdDevPKI(args []string) error {
	fs := flag.NewFlagSet("dev-pki", flag.ExitOnError)
	out := fs.String("out", "pki", "output directory")
	var sources, hosts multiFlag
	fs.Var(&sources, "source", "collector certificate for this source (repeatable)")
	fs.Var(&hosts, "host", "server name or IP (repeatable; default localhost, 127.0.0.1)")
	fs.Parse(args)
	if len(hosts) == 0 {
		hosts = multiFlag{"localhost", "127.0.0.1"}
	}
	// Учебный УЦ уже есть — сертификаты выпускаются под ним, ничего не
	// затирается: новый УЦ сделал бы негодными все выданные сертификаты.
	exists := func(name string) bool { _, err := os.Stat(filepath.Join(*out, name)); return err == nil }
	var ca *pki.CA
	var err error
	switch {
	case exists("ca.crt") && exists("ca.key"):
		if ca, err = pki.LoadCA(*out); err != nil {
			return err
		}
	case exists("ca.crt"):
		return fmt.Errorf("dev-pki: %s holds ca.crt without ca.key: certificates cannot be issued under it, and it is not overwritten", *out)
	default:
		if ca, err = pki.NewCA("evidencestore demo collectors CA"); err != nil {
			return err
		}
		if err := ca.Save(*out); err != nil {
			return err
		}
	}
	if !exists("server.crt") {
		srv, err := ca.Server(hosts...)
		if err != nil {
			return err
		}
		if err := srv.Write(*out, "server"); err != nil {
			return err
		}
	}
	for _, s := range sources {
		if exists(s + ".crt") {
			return fmt.Errorf("dev-pki: %s already exists and is not overwritten", filepath.Join(*out, s+".crt"))
		}
		c, err := ca.Client(s)
		if err != nil {
			return err
		}
		if err := c.Write(*out, s); err != nil {
			return err
		}
		fmt.Printf("%s: cert_sha256 %s\n", s, config.CertFingerprint(c.Cert.Raw))
	}
	fmt.Printf("demo PKI written to %s (ca.crt, server.crt/key, <source>.crt/key)\n", *out)
	return nil
}

func cmdProof(args []string) error {
	fs := flag.NewFlagSet("proof", flag.ExitOnError)
	source := fs.String("source", "", "source name")
	seq := fs.Uint64("seq", 0, "record number at the source")
	dek := fs.Bool("dek", false, "attach the key of this one record so the auditor can open the body")
	toHead := fs.Uint64("to-head", 0, "extend the bundle at least up to this chain head: one a witness saw (esverify -heads names it)")
	out := fs.String("out", "", "write the bundle here instead of stdout")
	from := fs.String("from", "", "a window of time: every record received from this time (RFC 3339, with -to)")
	to := fs.String("to", "", "a window of time: up to this time (RFC 3339)")
	window := fs.Bool("window", false, "with -from and -to: every source in the window, not one (for an investigation inside the organization)")
	subject := fs.String("subject", "", "with -source, -from and -to: open the records of this subject only (the value of the source's subject_field); the other records of the window stay closed")
	showLabel := fs.Bool("show-label", false, "with -seq: issue the bundle also for a record with a subject label whose month key is destroyed or awaits destruction; its header, the label in it, is shown (a dispute over the collector's promise)")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	// Пустое значение из скрипта не должно молча стать обычным пакетом: с -dek
	// он открыл бы всех.
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "subject" && *subject == "" {
			err = errors.New("proof: -subject is empty")
		}
	})
	if err != nil {
		return err
	}
	if *from != "" || *to != "" || *window || *subject != "" {
		if *from == "" || *to == "" || *seq != 0 {
			return errors.New("proof: a window takes both -from and -to, and no -seq")
		}
		if *showLabel {
			return errors.New("proof: -show-label is for a single-record bundle (-source S -seq N): a window bundle sends a month whose key is closed as leaves")
		}
		if *subject != "" && (*window || *source == "") {
			return errors.New("proof: -subject takes one source: -source S, without -window")
		}
		if *subject != "" && *dek {
			return errors.New("proof: -subject attaches the record keys of that subject, and -dek would ask for all of them: drop -dek")
		}
		// Без -window — пакет по источнику (п. 28): чужих источников
		// аудитор не видит. Все источники — только явно.
		path := "/admin/proof-source"
		switch {
		case *window:
			path = "/admin/proof-window"
		case *source == "":
			return errors.New("proof: a window takes -source S (one source, for an auditor from outside) or -window (every source, for an investigation inside the organization)")
		}
		q := url.Values{"from": {*from}, "to": {*to}, "source": {*source}}
		if *dek {
			q.Set("dek", "1")
		}
		if *subject != "" {
			q.Set("subject", *subject)
		}
		if *toHead > 0 {
			q.Set("to_head", fmt.Sprint(*toHead))
		}
		body, err := adminDo(cfg, http.MethodGet, path+"?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		return output(*out, body)
	}
	if *source == "" || *seq == 0 {
		return errors.New("proof: name the record: -source S -seq N, or a window of them: -source S -from T -to T (evidencestore help)")
	}
	q := url.Values{"source": {*source}, "seq": {fmt.Sprint(*seq)}}
	if *dek {
		q.Set("dek", "1")
	}
	if *showLabel {
		q.Set("show_label", "1")
	}
	if *toHead > 0 {
		q.Set("to_head", fmt.Sprint(*toHead))
	}
	body, err := adminDo(cfg, http.MethodGet, "/admin/proof?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	return output(*out, body)
}

func cmdSealStatement(args []string) error {
	fs := flag.NewFlagSet("seal-statement", flag.ExitOnError)
	out := fs.String("out", "", "write the statement to FILE (default: stdout)")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	text, err := store.SealStatement(cfg)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = os.Stdout.Write(text)
		return err
	}
	return os.WriteFile(*out, text, 0o644)
}

func cmdTSARoot(args []string) error {
	fs := flag.NewFlagSet("tsa-root", flag.ExitOnError)
	out := fs.String("out", "tsa-root.crt", "where to write the DER certificate")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	body, err := adminDo(cfg, http.MethodGet, "/admin/tsa-root", nil)
	if err != nil {
		return err
	}
	return output(*out, body)
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	from := fs.String("from", "", "replica URL (default: replica.url from the config)")
	key := fs.String("store-key", "", "pinned store public key (base64): the copy's signed head is checked against it")
	copyKeyPath := fs.String("copy-key", "", "the copy's key file (default: copy.key in keys.backup_dir)")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	if *from == "" {
		*from = cfg.Replica.URL
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(*key, "="))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return errors.New("restore: -store-key must be the store's base64 Ed25519 public key")
	}
	if *copyKeyPath == "" {
		if cfg.Keys.BackupDir == "" {
			return errors.New("restore: the copy is encrypted: give -copy-key, or set keys.backup_dir where copy.key lies")
		}
		*copyKeyPath = filepath.Join(cfg.Keys.BackupDir, store.CopyKeyFileName)
	}
	copyKey, err := os.ReadFile(*copyKeyPath)
	if err != nil {
		return fmt.Errorf("restore: the copy key: %w", err)
	}
	remote, err := ship.OpenRemote(*from)
	if err != nil {
		return err
	}
	rep, err := store.RestoreReplica(context.Background(), remote, cfg.DataDir, ed25519.PublicKey(raw), copyKey)
	if err != nil {
		return err
	}
	// Сверены только звенья цепи: журнал улик и листья сверяет первый запуск
	// (W-07, P-47). «verified» без оговорки толкал выбросить другую копию
	// data_dir, хотя испорченный кусок копии виден только позже.
	fmt.Printf("restored %d files, %d bytes; chain links verified up to signed head %d\n", rep.Files, rep.Bytes, rep.HeadSeq)
	fmt.Printf("restored from copy generation %d; the store writes the copy on as generation %d, from scratch (gen/%020d/ in the copy; earlier generations stay as they are)\n", rep.Generation, rep.NextGeneration, rep.NextGeneration)
	fmt.Println("the evidence log and the leaves are not checked against the chain here: a chunk damaged in the copy does not decrypt and stops the restore, but a file already damaged in data_dir before it was copied shows only at the first start, which checks every record already in the chain and refuses one that differs (records past the last signed head have no leaf to check against); do not discard another copy of data_dir before that start passes")
	fmt.Printf("copy.key is in %s already (it opened the copy);\n", cfg.DataDir)
	fmt.Printf("now put keyring.dat into %s and sign.key into %s (from keys.backup_dir),\n", cfg.DataDir, filepath.Join(cfg.DataDir, "chain"))
	if cfg.Keys.RootsMirrorDir != "" {
		fmt.Printf("make sure roots_dir %s exists (the store reads missing roots from the mirror %s),\n", cfg.RootsDir, cfg.Keys.RootsMirrorDir)
	} else {
		fmt.Println("put the roots back into roots_dir (without keys.roots_mirror_dir there is no copy the store knows of),")
	}
	fmt.Println("then run `evidencestore serve` and check `evidencestore status` for orphan_roots")
	return nil
}

// cmdExclude — запуск без записей журнала улик, которые не те, что под их
// листьями (DECISIONS, п. 90). Без -positions — только перечень: подъём до
// решения о таких записях, в цепь ничего не пишется. С -positions — подъём со
// словом оператора: события исключения ложатся в цепь, и хранилище
// закрывается; принимать улики — обычный serve. Сервер в это время стоит:
// data_dir под замком.
func cmdExclude(args []string) error {
	fs := flag.NewFlagSet("exclude", flag.ExitOnError)
	positions := fs.String("positions", "", "positions of the records to exclude, as the start lists them (17,42,100-180)")
	by := fs.String("by", "", "who decides: written into the chain with each exclusion")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *positions == "" {
		if *by != "" {
			return errors.New("exclude: -by goes with -positions")
		}
		err := store.CheckEvidence(cfg, store.Options{Logger: log})
		var damaged *store.DamagedError
		switch {
		case errors.As(err, &damaged):
			pos := make([]uint64, len(damaged.Records))
			for i, d := range damaged.Records {
				fmt.Println(d)
				pos[i] = d.Position
			}
			fmt.Printf("%d records are not the ones their chain leaves hold; restore data_dir from a copy taken before the damage, if there is one, or exclude them: evidencestore exclude -config <file> -positions %s -by <name>\n", len(pos), store.FormatPositions(pos))
			return nil
		case err != nil:
			return err
		}
		fmt.Println("every evidence record the chain knows matches its leaf (or is excluded already): nothing to exclude")
		return nil
	}
	if strings.TrimSpace(*by) == "" {
		return errors.New("exclude: name who decides with -by: it goes into the chain with each exclusion")
	}
	list, err := store.ParsePositions(*positions)
	if err != nil {
		return fmt.Errorf("exclude: -positions: %w", err)
	}
	st, err := store.Open(cfg, store.Options{Logger: log, NoBackground: true, Exclude: list, ExcludeBy: strings.TrimSpace(*by)})
	if err != nil {
		return err
	}
	excluded := st.Excluded()
	if err := st.Close(); err != nil {
		return err
	}
	for _, d := range excluded {
		fmt.Println(d)
	}
	fmt.Printf("%d evidence records are excluded; the chain holds an exclusion event for each, and proofs that need them are refused. Start the store as usual (serve)\n", len(excluded))
	return nil
}

func cmdKeys(args []string) error {
	if len(args) == 0 {
		return errors.New("keys: list|due|deactivate|schedule|cancel|complete|destroy-orphan-roots")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("keys "+sub, flag.ExitOnError)
	scope := fs.String("scope", "", "key scope, e.g. abs-core/2026-09")
	wait := fs.String("wait", "", "waiting period before destruction (default keys.min_wait)")
	force := fs.Bool("force", false, "deactivate: also the current month (intake from the source stops until the month ends)")
	var approve multiFlag
	fs.Var(&approve, "approve", "approver name (repeatable)")
	switch sub {
	case "list":
		return adminGet(args, "/admin/keys", fs)
	case "due":
		return adminGet(args, "/admin/keys/due", fs)
	case "complete":
		return adminPost(args, "/admin/keys/complete", nil, fs)
	case "destroy-orphan-roots":
		return adminPost(args, "/admin/keys/destroy-orphan-roots", nil, fs)
	case "deactivate":
		return adminPost(args, "/admin/keys/deactivate", func() any {
			return map[string]any{"scopes": []string{*scope}, "force": *force}
		}, fs)
	case "schedule":
		return adminPost(args, "/admin/keys/schedule", func() any {
			return server.ScheduleRequest{Scope: *scope, Wait: *wait, Approvals: approve}
		}, fs)
	case "cancel":
		return adminPost(args, "/admin/keys/cancel", func() any {
			return server.ScheduleRequest{Scope: *scope, Approvals: approve}
		}, fs)
	}
	return fmt.Errorf("keys: unknown subcommand %q", sub)
}

func cmdSources(args []string) error {
	if len(args) == 0 || args[0] != "bind" {
		return errors.New("sources: bind")
	}
	fs := flag.NewFlagSet("sources bind", flag.ExitOnError)
	source := fs.String("source", "", "source name")
	epoch := fs.String("epoch", "", "collector epoch (32 hex digits, from the collector's error message)")
	return adminPost(args[1:], "/admin/sources/bind", func() any {
		return server.BindRequest{Source: *source, Epoch: *epoch}
	}, fs)
}

func adminGet(args []string, path string, fs *flag.FlagSet) error {
	if fs == nil {
		fs = flag.NewFlagSet(path, flag.ExitOnError)
	}
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	body, err := adminDo(cfg, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	return output("", body)
}

func adminPost(args []string, path string, payload func() any, fs *flag.FlagSet) error {
	if fs == nil {
		fs = flag.NewFlagSet(path, flag.ExitOnError)
	}
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	var data []byte
	if payload != nil {
		data, _ = json.Marshal(payload())
	}
	body, err := adminDo(cfg, http.MethodPost, path, data)
	if err != nil {
		return err
	}
	return output("", body)
}

func adminDo(cfg *config.Config, method, path string, payload []byte) ([]byte, error) {
	client := &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", cfg.AdminSocket)
		}},
	}
	req, err := http.NewRequest(method, "http://admin"+path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("admin socket %s (is the server running?): %w", cfg.AdminSocket, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var e server.ErrorResponse
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			return nil, fmt.Errorf("%s: %s", resp.Status, e.Error)
		}
		return nil, fmt.Errorf("%s: %s", resp.Status, body)
	}
	return body, nil
}

func output(path string, body []byte) error {
	if path == "" {
		_, err := os.Stdout.Write(body)
		return err
	}
	// Пакет с ключом записи открывает тело: файл — только владельцу.
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "written %s (%d bytes)\n", path, len(body))
	return nil
}
