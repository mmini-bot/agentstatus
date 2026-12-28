package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/roster"
	"github.com/mmini-bot/agentstatus/internal/vectors"
)

type cliFailure struct {
	exit int
	code string
	msg  string
	have int
	need int
}

func (f *cliFailure) print() int {
	if f == nil {
		return 0
	}
	fmt.Fprintf(os.Stderr, "agentstatus roster: %s: %s\n", f.code, f.msg)
	return f.exit
}

func rosterFail(exit int, code, msg string) *cliFailure {
	return &cliFailure{exit: exit, code: code, msg: msg}
}

func rosterUsage(msg string) int {
	fmt.Fprintf(os.Stderr, "agentstatus roster: usage: %s\n", msg)
	return 2
}

func rosterFromError(err error, fallbackCode string) *cliFailure {
	var re *roster.Error
	if errors.As(err, &re) {
		msg := re.Message
		if msg == "" {
			msg = re.Code
		}
		return rosterFail(1, re.Code, msg)
	}
	return rosterFail(1, fallbackCode, err.Error())
}

func rosterFromIO(op string, err error) *cliFailure {
	return rosterFail(3, "io_error", op+": "+err.Error())
}

func rosterPrintUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: agentstatus roster <command> [flags]

Commands:
  keygen --out PREFIX
  pin --cert FILE
  init --signing-key PUBFILE... --threshold N --out DRAFT
  signers set --draft DRAFT --signing-key PUBFILE... --threshold N
  node add --draft DRAFT --id ID --key PUBFILE [--role R]... [--listen HOST:PORT] [--pin HEX]...
  node update ...
  node remove --draft DRAFT --id ID
  agent add --draft DRAFT --id ID --node NODE
  agent remove --draft DRAFT --id ID
  holder add --draft DRAFT --agent ID --node NODE
  holder remove --draft DRAFT --agent ID --node NODE
  cred issue --draft DRAFT --id ID --node NODE --scope S --agent ID... [--holder-for ID]... [--not-before TS] [--valid-for DURATION]
  cred revoke --draft DRAFT --id ID
  key revoke --draft DRAFT --key ed25519:HEX
  sign --draft DRAFT --key KEYFILE (--prev ROSTER | --seq N) [--valid-for 30d] --out ROSTER
  sign --roster ROSTER --key KEYFILE --out ROSTER2
  verify ROSTER (--anchor FILE | --prev ROSTER...) [--at TS] [--skew 60s] [--partial]
  list ROSTER (--anchor FILE | --prev ROSTER... | --unverified) [--kind K] [--json]
  export-anchor --roster ROSTER (--anchor FILE | --prev ROSTER...) --out FILE
  vectors DIR

See docs/roster-spec.md for the file formats and exit codes.
`)
}

func newRosterFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("roster "+name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(os.Stdout, "Usage: agentstatus roster %s [flags]\n\nFlags:\n", name)
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
		fs.SetOutput(os.Stderr)
	}
	return fs
}

// parseRosterFlags parses flags mixed with positional arguments so commands
// like `verify ROSTER --anchor FILE` work as documented.
func parseRosterFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var flagArgs []string
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	return pos, nil
}

func parseRosterDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty duration")
	}
	if strings.HasSuffix(s, "d") {
		days, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func rosterReadFile(path string) ([]byte, *cliFailure) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, rosterFromIO("reading "+path, err)
	}
	return data, nil
}

func rosterWriteNew(path string, data []byte, mode os.FileMode) *cliFailure {
	if _, err := os.Lstat(path); err == nil {
		return rosterFail(4, "exists", "output file exists: "+path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return rosterFromIO("checking "+path, err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return rosterFail(4, "exists", "output file exists: "+path)
		}
		return rosterFromIO("creating "+path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return rosterFromIO("writing "+path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return rosterFromIO("closing "+path, err)
	}
	if mode&0o077 != 0 {
		_ = os.Chmod(path, mode)
	}
	return nil
}

func rosterWriteReplace(path string, data []byte, mode os.FileMode) *cliFailure {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return rosterFromIO("creating temporary file for "+path, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return rosterFromIO("setting mode on "+path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return rosterFromIO("writing "+path, err)
	}
	if err := tmp.Close(); err != nil {
		return rosterFromIO("closing "+path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return rosterFromIO("replacing "+path, err)
	}
	return nil
}

func rosterLoadDraft(path string) (*roster.Draft, *cliFailure) {
	data, f := rosterReadFile(path)
	if f != nil {
		return nil, f
	}
	d, err := roster.ParseDraft(data)
	if err != nil {
		return nil, rosterFromError(err, "invalid_draft")
	}
	return d, nil
}

func rosterSaveDraft(path string, d *roster.Draft) *cliFailure {
	if err := roster.ValidateDraft(d); err != nil {
		return rosterFromError(err, "invalid_draft")
	}
	data, err := roster.EncodeDraft(d)
	if err != nil {
		return rosterFromError(err, "invalid_draft")
	}
	return rosterWriteReplace(path, data, 0o600)
}

func rosterLoadPrivateKey(path string) (ed25519.PrivateKey, *cliFailure) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, rosterFromIO("reading "+path, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, rosterFail(3, "unsafe_key_permissions", "private key file must be mode 0600: "+path)
	}
	data, f := rosterReadFile(path)
	if f != nil {
		return nil, f
	}
	priv, err := roster.ParsePrivateKeyFile(data)
	if err != nil {
		return nil, rosterFail(1, "invalid_key", err.Error())
	}
	return priv, nil
}

func rosterLoadPublicKeyFile(path string) (ed25519.PublicKey, *cliFailure) {
	data, f := rosterReadFile(path)
	if f != nil {
		return nil, f
	}
	pub, err := roster.ParsePublicKeyFile(data)
	if err != nil {
		return nil, rosterFail(1, "invalid_key", err.Error())
	}
	return pub, nil
}

func rosterCLI(args []string) int {
	if len(args) == 0 {
		rosterPrintUsage(os.Stderr)
		return 2
	}
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "help", "-h", "--help":
		rosterPrintUsage(os.Stdout)
		return 0
	case "keygen":
		return rosterKeygenCLI(rest)
	case "pin":
		return rosterPinCLI(rest)
	case "init", "draft":
		return rosterInitCLI(rest)
	case "signers":
		if len(rest) > 0 && rest[0] == "set" {
			return rosterSignersSetCLI(rest[1:])
		}
		return rosterUsage("expected: signers set")
	case "node":
		if len(rest) == 0 {
			return rosterUsage("expected: node add|update|remove")
		}
		switch rest[0] {
		case "add":
			return rosterNodeAddCLI(rest[1:])
		case "update":
			return rosterNodeUpdateCLI(rest[1:])
		case "remove":
			return rosterNodeRemoveCLI(rest[1:])
		default:
			return rosterUsage("unknown node subcommand " + rest[0])
		}
	case "agent":
		if len(rest) == 0 {
			return rosterUsage("expected: agent add|remove|list")
		}
		switch rest[0] {
		case "add":
			return rosterAgentAddCLI(rest[1:])
		case "remove":
			return rosterAgentRemoveCLI(rest[1:])
		case "list":
			return rosterListCLI(append([]string{"--kind", "agents"}, rest[1:]...))
		default:
			return rosterUsage("unknown agent subcommand " + rest[0])
		}
	case "agents":
		if len(rest) > 0 && rest[0] == "list" {
			return rosterListCLI(append([]string{"--kind", "agents"}, rest[1:]...))
		}
		return rosterUsage("expected: agents list")
	case "holder":
		if len(rest) == 0 {
			return rosterUsage("expected: holder add|remove")
		}
		switch rest[0] {
		case "add":
			return rosterHolderCLI(rest[1:], true)
		case "remove":
			return rosterHolderCLI(rest[1:], false)
		default:
			return rosterUsage("unknown holder subcommand " + rest[0])
		}
	case "cred", "credential":
		if len(rest) == 0 {
			return rosterUsage("expected: cred issue|revoke")
		}
		switch rest[0] {
		case "issue":
			return rosterCredIssueCLI(rest[1:])
		case "revoke":
			return rosterCredRevokeCLI(rest[1:])
		default:
			return rosterUsage("unknown cred subcommand " + rest[0])
		}
	case "key":
		if len(rest) > 0 && rest[0] == "revoke" {
			return rosterKeyRevokeCLI(rest[1:])
		}
		return rosterUsage("expected: key revoke")
	case "sign":
		return rosterSignCLI(rest)
	case "verify":
		return rosterVerifyCLI(rest)
	case "list":
		return rosterListCLI(rest)
	case "export-anchor":
		return rosterExportAnchorCLI(rest)
	case "vectors":
		return rosterVectorsCLI(rest)
	default:
		return rosterUsage("unknown command " + cmd)
	}
}

func rosterKeygenCLI(args []string) int {
	fs := newRosterFlagSet("keygen")
	out := fs.String("out", "", "output prefix; writes PREFIX.key (0600) and PREFIX.pub")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || strings.TrimSpace(*out) == "" {
		return rosterUsage("keygen requires --out PREFIX and no positional arguments")
	}
	keyPath := *out + ".key"
	pubPath := *out + ".pub"
	for _, p := range []string{keyPath, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return rosterFail(4, "exists", "output file exists: "+p).print()
		} else if !errors.Is(err, os.ErrNotExist) {
			return rosterFromIO("checking "+p, err).print()
		}
	}
	kp, err := roster.GenerateKey()
	if err != nil {
		return rosterFromIO("generating key", err).print()
	}
	privText, err := roster.FormatPrivateKeyFile(kp.Private)
	if err != nil {
		return rosterFail(1, "invalid_key", err.Error()).print()
	}
	pubText := roster.FormatPublicKeyFile(kp.Public)
	if f := rosterWriteNew(keyPath, []byte(privText), 0o600); f != nil {
		return f.print()
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		_ = os.Remove(keyPath)
		return rosterFromIO("setting mode on "+keyPath, err).print()
	}
	if f := rosterWriteNew(pubPath, []byte(pubText), 0o644); f != nil {
		_ = os.Remove(keyPath)
		return f.print()
	}
	fmt.Fprintf(os.Stdout, "kid=%s key=%s\n", kp.KID, roster.PublicKeyText(kp.Public))
	return 0
}

func rosterPinCLI(args []string) int {
	fs := newRosterFlagSet("pin")
	certPath := fs.String("cert", "", "PEM certificate file; the first certificate is the leaf")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || strings.TrimSpace(*certPath) == "" {
		return rosterUsage("pin requires --cert FILE")
	}
	data, f := rosterReadFile(*certPath)
	if f != nil {
		return f.print()
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return rosterFail(1, "invalid_cert", "no PEM certificate found").print()
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return rosterFail(1, "invalid_cert", err.Error()).print()
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	fmt.Fprintln(os.Stdout, hex.EncodeToString(sum[:]))
	return 0
}

func rosterReadSigningKeys(paths []string) ([]roster.SigningKey, *cliFailure) {
	out := make([]roster.SigningKey, 0, len(paths))
	seenKID := map[string]bool{}
	seenKey := map[string]bool{}
	for _, path := range paths {
		pub, f := rosterLoadPublicKeyFile(path)
		if f != nil {
			return nil, f
		}
		keyText := roster.PublicKeyText(pub)
		kid := roster.KeyID(pub)
		if seenKID[kid] || seenKey[keyText] {
			return nil, rosterFail(1, "inconsistent", "duplicate signing key")
		}
		seenKID[kid] = true
		seenKey[keyText] = true
		out = append(out, roster.SigningKey{KID: kid, Key: keyText})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KID < out[j].KID })
	return out, nil
}

func rosterInitCLI(args []string) int {
	fs := newRosterFlagSet("init")
	var signingKeys repeatFlag
	fs.Var(&signingKeys, "signing-key", "coordinator public key file; repeatable")
	threshold := fs.Int("threshold", 0, "number of signatures required")
	out := fs.String("out", "", "draft output file")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || len(signingKeys) == 0 || *threshold <= 0 || strings.TrimSpace(*out) == "" {
		return rosterUsage("init requires --signing-key (repeatable), --threshold N and --out DRAFT")
	}
	keys, f := rosterReadSigningKeys(signingKeys)
	if f != nil {
		return f.print()
	}
	if *threshold > len(keys) {
		return rosterFail(1, "schema", "threshold exceeds signing key count").print()
	}
	d := &roster.Draft{
		Version:            1,
		Threshold:          int64(*threshold),
		SigningKeys:        keys,
		Nodes:              []roster.Node{},
		Agents:             []roster.Agent{},
		Credentials:        []roster.Credential{},
		RevokedKeys:        []roster.DraftRevokedKey{},
		RevokedCredentials: []roster.DraftRevokedCredential{},
	}
	if err := roster.ValidateDraft(d); err != nil {
		return rosterFromError(err, "invalid_draft").print()
	}
	data, err := roster.EncodeDraft(d)
	if err != nil {
		return rosterFromError(err, "invalid_draft").print()
	}
	if f := rosterWriteNew(*out, data, 0o600); f != nil {
		return f.print()
	}
	return 0
}

func rosterSignersSetCLI(args []string) int {
	fs := newRosterFlagSet("signers set")
	var signingKeys repeatFlag
	fs.Var(&signingKeys, "signing-key", "coordinator public key file; repeatable")
	threshold := fs.Int("threshold", 0, "number of signatures required")
	draftPath := fs.String("draft", "", "draft file to update")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || len(signingKeys) == 0 || *threshold <= 0 || *draftPath == "" {
		return rosterUsage("signers set requires --draft DRAFT --signing-key PUBFILE... --threshold N")
	}
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	keys, f := rosterReadSigningKeys(signingKeys)
	if f != nil {
		return f.print()
	}
	if *threshold > len(keys) {
		return rosterFail(1, "schema", "threshold exceeds signing key count").print()
	}
	d.SigningKeys = keys
	d.Threshold = int64(*threshold)
	if f := rosterSaveDraft(*draftPath, d); f != nil {
		return f.print()
	}
	return 0
}

func normalizeUniqueSorted(list []string) []string {
	if len(list) == 0 {
		return []string{}
	}
	sort.Strings(list)
	out := list[:0]
	for _, s := range list {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func rosterNodeAddCLI(args []string) int {
	return rosterNodeMutateCLI(args, false)
}

func rosterNodeUpdateCLI(args []string) int {
	return rosterNodeMutateCLI(args, true)
}

func rosterNodeMutateCLI(args []string, update bool) int {
	name := "node add"
	if update {
		name = "node update"
	}
	fs := newRosterFlagSet(name)
	draftPath := fs.String("draft", "", "draft file to update")
	id := fs.String("id", "", "node id")
	keyFile := fs.String("key", "", "node public key file")
	var roles repeatFlag
	fs.Var(&roles, "role", "role label; repeatable")
	listen := fs.String("listen", "", "listen address host:port")
	var pins repeatFlag
	fs.Var(&pins, "pin", "TLS SPKI SHA-256 hex pin; repeatable, at most 2")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *draftPath == "" || (!update && (*id == "" || *keyFile == "")) || (update && *id == "") {
		return rosterUsage(name + " requires --draft DRAFT --id ID (and --key PUBFILE for add)")
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	idx := -1
	for i := range d.Nodes {
		if d.Nodes[i].ID == *id {
			idx = i
			break
		}
	}
	if update && idx < 0 {
		return rosterFail(1, "not_found", "node does not exist: "+*id).print()
	}
	if !update && idx >= 0 {
		return rosterFail(1, "exists", "node id already exists: "+*id).print()
	}
	if !roster.ValidNodeID(*id) {
		return rosterFail(1, "schema", "invalid node id").print()
	}
	var node roster.Node
	if update {
		node = d.Nodes[idx]
	} else {
		node = roster.Node{ID: *id, Roles: []string{}, TLSSPKISHA256: []string{}}
	}
	if visited["key"] || !update {
		pub, f := rosterLoadPublicKeyFile(*keyFile)
		if f != nil {
			return f.print()
		}
		keyText := roster.PublicKeyText(pub)
		for i := range d.Nodes {
			if i != idx && d.Nodes[i].Key == keyText {
				return rosterFail(1, "exists", "node key already exists").print()
			}
		}
		for _, sk := range d.SigningKeys {
			if sk.Key == keyText {
				return rosterFail(1, "exists", "key is a signing key").print()
			}
		}
		for _, rk := range d.RevokedKeys {
			if rk.Key == keyText {
				return rosterFail(1, "exists", "key is revoked").print()
			}
		}
		node.Key = keyText
	}
	if visited["role"] {
		for _, r := range roles {
			if !roster.ValidRole(r) {
				return rosterFail(1, "schema", "invalid role "+r).print()
			}
		}
		node.Roles = normalizeUniqueSorted(append([]string(nil), roles...))
	}
	if visited["listen"] {
		if *listen == "" {
			node.HasListen = false
			node.Listen = ""
		} else {
			if _, _, ok := roster.ParseListenAddress(*listen); !ok {
				return rosterFail(1, "schema", "invalid listen address").print()
			}
			node.HasListen = true
			node.Listen = *listen
		}
	}
	if visited["pin"] {
		if len(pins) > 2 {
			return rosterFail(1, "schema", "at most 2 TLS pins are allowed").print()
		}
		for _, p := range pins {
			if !roster.ValidHexDigest(p) {
				return rosterFail(1, "schema", "invalid TLS pin").print()
			}
		}
		node.TLSSPKISHA256 = normalizeUniqueSorted(append([]string(nil), pins...))
	}
	if !node.HasListen && len(node.TLSSPKISHA256) > 0 {
		return rosterFail(1, "schema", "TLS pins require a listen address").print()
	}
	if update {
		d.Nodes[idx] = node
	} else {
		d.Nodes = append(d.Nodes, node)
	}
	if f := rosterSaveDraft(*draftPath, d); f != nil {
		return f.print()
	}
	return 0
}

func rosterNodeRemoveCLI(args []string) int {
	fs := newRosterFlagSet("node remove")
	draftPath := fs.String("draft", "", "draft file to update")
	id := fs.String("id", "", "node id")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *draftPath == "" || *id == "" {
		return rosterUsage("node remove requires --draft DRAFT --id ID")
	}
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	idx := -1
	for i := range d.Nodes {
		if d.Nodes[i].ID == *id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return rosterFail(1, "not_found", "node does not exist").print()
	}
	for _, a := range d.Agents {
		if a.Node == *id {
			return rosterFail(1, "inconsistent", "node owns agents").print()
		}
		for _, h := range a.Holders {
			if h == *id {
				return rosterFail(1, "inconsistent", "node is a named holder").print()
			}
		}
	}
	for _, c := range d.Credentials {
		if c.Node == *id {
			return rosterFail(1, "inconsistent", "node holds credentials").print()
		}
	}
	d.Nodes = append(d.Nodes[:idx], d.Nodes[idx+1:]...)
	if f := rosterSaveDraft(*draftPath, d); f != nil {
		return f.print()
	}
	return 0
}

func rosterAgentAddCLI(args []string) int {
	fs := newRosterFlagSet("agent add")
	draftPath := fs.String("draft", "", "draft file to update")
	id := fs.String("id", "", "agent id")
	node := fs.String("node", "", "owning node id")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *draftPath == "" || *id == "" || *node == "" {
		return rosterUsage("agent add requires --draft DRAFT --id ID --node NODE")
	}
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	if !roster.ValidAgentID(*id) {
		return rosterFail(1, "schema", "invalid agent id").print()
	}
	var owner *roster.Node
	for i := range d.Nodes {
		if d.Nodes[i].ID == *node {
			owner = &d.Nodes[i]
			break
		}
	}
	if owner == nil {
		return rosterFail(1, "not_found", "node does not exist").print()
	}
	if !owner.HasListen {
		return rosterFail(1, "inconsistent", "node has no listen address").print()
	}
	for _, a := range d.Agents {
		if a.ID == *id {
			return rosterFail(1, "exists", "agent id already exists").print()
		}
	}
	d.Agents = append(d.Agents, roster.Agent{ID: *id, Node: *node, Holders: []string{}})
	if f := rosterSaveDraft(*draftPath, d); f != nil {
		return f.print()
	}
	return 0
}

func rosterAgentRemoveCLI(args []string) int {
	fs := newRosterFlagSet("agent remove")
	draftPath := fs.String("draft", "", "draft file to update")
	id := fs.String("id", "", "agent id")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *draftPath == "" || *id == "" {
		return rosterUsage("agent remove requires --draft DRAFT --id ID")
	}
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	idx := -1
	for i := range d.Agents {
		if d.Agents[i].ID == *id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return rosterFail(1, "not_found", "agent does not exist").print()
	}
	for _, c := range d.Credentials {
		if containsStringCLI(c.Agents, *id) || containsStringCLI(c.HolderFor, *id) {
			return rosterFail(1, "inconsistent", "agent is referenced by a credential").print()
		}
	}
	d.Agents = append(d.Agents[:idx], d.Agents[idx+1:]...)
	if f := rosterSaveDraft(*draftPath, d); f != nil {
		return f.print()
	}
	return 0
}

func containsStringCLI(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func rosterHolderCLI(args []string, add bool) int {
	name := "holder add"
	if !add {
		name = "holder remove"
	}
	fs := newRosterFlagSet(name)
	draftPath := fs.String("draft", "", "draft file to update")
	agent := fs.String("agent", "", "agent id")
	node := fs.String("node", "", "node id")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *draftPath == "" || *agent == "" || *node == "" {
		return rosterUsage(name + " requires --draft DRAFT --agent ID --node NODE")
	}
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	aidx := -1
	for i := range d.Agents {
		if d.Agents[i].ID == *agent {
			aidx = i
			break
		}
	}
	if aidx < 0 {
		return rosterFail(1, "not_found", "agent does not exist").print()
	}
	if !roster.ValidNodeID(*node) {
		return rosterFail(1, "schema", "invalid node id").print()
	}
	nodeExists := false
	for _, n := range d.Nodes {
		if n.ID == *node {
			nodeExists = true
			break
		}
	}
	if !nodeExists {
		return rosterFail(1, "not_found", "node does not exist").print()
	}
	holders := d.Agents[aidx].Holders
	has := containsStringCLI(holders, *node)
	if add {
		if has {
			return rosterFail(1, "exists", "node is already a holder").print()
		}
		d.Agents[aidx].Holders = normalizeUniqueSorted(append(holders, *node))
	} else {
		if !has {
			return rosterFail(1, "not_found", "node is not a holder").print()
		}
		for _, c := range d.Credentials {
			if c.Node == *node && containsStringCLI(c.HolderFor, *agent) {
				return rosterFail(1, "inconsistent", "holder is still referenced by a credential holder_for").print()
			}
		}
		out := make([]string, 0, len(holders)-1)
		for _, h := range holders {
			if h != *node {
				out = append(out, h)
			}
		}
		d.Agents[aidx].Holders = normalizeUniqueSorted(out)
	}
	if f := rosterSaveDraft(*draftPath, d); f != nil {
		return f.print()
	}
	return 0
}

func rosterCredIssueCLI(args []string) int {
	fs := newRosterFlagSet("cred issue")
	draftPath := fs.String("draft", "", "draft file to update")
	id := fs.String("id", "", "credential id")
	node := fs.String("node", "", "node that may present the credential")
	scope := fs.String("scope", "", "scope name")
	var agents repeatFlag
	fs.Var(&agents, "agent", "agent id in scope; repeatable")
	var holderFor repeatFlag
	fs.Var(&holderFor, "holder-for", "agent id claimed for holder standing; repeatable")
	notBeforeStr := fs.String("not-before", "", "start timestamp (default: time of signing)")
	validForStr := fs.String("valid-for", "30d", "credential lifetime, at most 90 days")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *draftPath == "" || *id == "" || *node == "" || *scope == "" || len(agents) == 0 {
		return rosterUsage("cred issue requires --draft --id --node --scope and at least one --agent")
	}
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	if !roster.ValidCredentialID(*id) {
		return rosterFail(1, "schema", "invalid credential id").print()
	}
	if !roster.ValidScope(*scope) {
		return rosterFail(1, "schema", "invalid scope").print()
	}
	if !roster.ValidNodeID(*node) {
		return rosterFail(1, "schema", "invalid node id").print()
	}
	nodeExists := false
	for _, n := range d.Nodes {
		if n.ID == *node {
			nodeExists = true
			break
		}
	}
	if !nodeExists {
		return rosterFail(1, "not_found", "node does not exist").print()
	}
	for _, a := range agents {
		if !roster.ValidAgentID(a) {
			return rosterFail(1, "schema", "invalid agent id").print()
		}
		found := false
		for _, ag := range d.Agents {
			if ag.ID == a {
				found = true
				break
			}
		}
		if !found {
			return rosterFail(1, "not_found", "agent does not exist: "+a).print()
		}
	}
	agentsNorm := normalizeUniqueSorted(append([]string(nil), agents...))
	var hfNorm []string
	if len(holderFor) > 0 {
		for _, a := range holderFor {
			if !roster.ValidAgentID(a) {
				return rosterFail(1, "schema", "invalid holder_for agent id").print()
			}
			if !containsStringCLI(agentsNorm, a) {
				return rosterFail(1, "inconsistent", "holder_for must be a subset of agents").print()
			}
			found := false
			for _, ag := range d.Agents {
				if ag.ID == a {
					if !containsStringCLI(ag.Holders, *node) {
						return rosterFail(1, "inconsistent", "credential node is not a holder of "+a).print()
					}
					found = true
					break
				}
			}
			if !found {
				return rosterFail(1, "not_found", "agent does not exist: "+a).print()
			}
		}
		hfNorm = normalizeUniqueSorted(append([]string(nil), holderFor...))
	} else {
		hfNorm = []string{}
	}
	for _, c := range d.Credentials {
		if c.ID == *id {
			return rosterFail(1, "exists", "credential id already used").print()
		}
	}
	for _, rc := range d.RevokedCredentials {
		if rc.ID == *id {
			return rosterFail(1, "exists", "credential id was already used").print()
		}
	}
	validFor, err := parseRosterDuration(*validForStr)
	if err != nil {
		return rosterFail(1, "invalid_duration", err.Error()).print()
	}
	if validFor <= 0 || validFor > roster.MaxValidity {
		return rosterFail(1, "schema", "credential validity must be positive and at most 90 days").print()
	}
	pendingNotBefore := strings.TrimSpace(*notBeforeStr) == ""
	var notBefore, notAfter time.Time
	if pendingNotBefore {
		// Preserve the validity window; the first signer resolves not_before
		// against the roster issuance time.
		notBefore = time.Unix(0, 0).UTC()
		notAfter = notBefore.Add(validFor)
	} else {
		t, ok := roster.ParseTimestamp(strings.TrimSpace(*notBeforeStr))
		if !ok {
			return rosterFail(1, "schema", "invalid --not-before timestamp").print()
		}
		notBefore = t
		notAfter = notBefore.Add(validFor)
		if !notBefore.Before(notAfter) {
			return rosterFail(1, "schema", "not_before must be before not_after").print()
		}
	}
	d.Credentials = append(d.Credentials, roster.Credential{
		ID: *id, Node: *node, Scope: *scope, Agents: agentsNorm, HolderFor: hfNorm,
		NotBefore: notBefore, NotAfter: notAfter,
	})
	if pendingNotBefore {
		if d.PendingCredentialNotBefore == nil {
			d.PendingCredentialNotBefore = make(map[string]bool)
		}
		d.PendingCredentialNotBefore[*id] = true
	}
	if f := rosterSaveDraft(*draftPath, d); f != nil {
		return f.print()
	}
	return 0
}

func rosterCredRevokeCLI(args []string) int {
	fs := newRosterFlagSet("cred revoke")
	draftPath := fs.String("draft", "", "draft file to update")
	id := fs.String("id", "", "credential id")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *draftPath == "" || *id == "" {
		return rosterUsage("cred revoke requires --draft DRAFT --id ID")
	}
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	idx := -1
	for i := range d.Credentials {
		if d.Credentials[i].ID == *id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return rosterFail(1, "not_found", "credential does not exist").print()
	}
	d.Credentials = append(d.Credentials[:idx], d.Credentials[idx+1:]...)
	d.RevokedCredentials = append(d.RevokedCredentials, roster.DraftRevokedCredential{ID: *id, Seq: nil})
	delete(d.PendingCredentialNotBefore, *id)
	if f := rosterSaveDraft(*draftPath, d); f != nil {
		return f.print()
	}
	return 0
}

func rosterKeyRevokeCLI(args []string) int {
	fs := newRosterFlagSet("key revoke")
	draftPath := fs.String("draft", "", "draft file to update")
	keyText := fs.String("key", "", "public key ed25519:<hex>")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *draftPath == "" || *keyText == "" {
		return rosterUsage("key revoke requires --draft DRAFT --key ed25519:HEX")
	}
	if _, err := roster.ParsePublicKeyText(*keyText); err != nil {
		return rosterFail(1, "schema", "invalid public key").print()
	}
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	for _, n := range d.Nodes {
		if n.Key == *keyText {
			return rosterFail(1, "inconsistent", "key is still in nodes").print()
		}
	}
	for _, k := range d.SigningKeys {
		if k.Key == *keyText {
			return rosterFail(1, "inconsistent", "key is still in signing_keys").print()
		}
	}
	for _, rk := range d.RevokedKeys {
		if rk.Key == *keyText {
			return rosterFail(1, "exists", "key is already revoked").print()
		}
	}
	d.RevokedKeys = append(d.RevokedKeys, roster.DraftRevokedKey{Key: *keyText, Seq: nil})
	if f := rosterSaveDraft(*draftPath, d); f != nil {
		return f.print()
	}
	return 0
}

func rosterSignCLI(args []string) int {
	fs := newRosterFlagSet("sign")
	draftPath := fs.String("draft", "", "draft file to freeze and sign")
	rosterPath := fs.String("roster", "", "partially signed roster for co-signing")
	prevPath := fs.String("prev", "", "previous roster file (new seq = prev seq + 1)")
	seqFlag := fs.Int64("seq", 0, "explicit roster sequence number")
	keyFile := fs.String("key", "", "private key file (mode 0600)")
	validForStr := fs.String("valid-for", "30d", "roster validity duration, at most 90 days")
	out := fs.String("out", "", "new roster output file")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *keyFile == "" || *out == "" {
		return rosterUsage("sign requires --key KEYFILE --out ROSTER")
	}
	priv, f := rosterLoadPrivateKey(*keyFile)
	if f != nil {
		return f.print()
	}
	if *rosterPath != "" {
		if *draftPath != "" || *prevPath != "" || *seqFlag != 0 {
			return rosterUsage("co-signer form requires --roster and --out only")
		}
		data, f := rosterReadFile(*rosterPath)
		if f != nil {
			return f.print()
		}
		r, err := roster.ParseRoster(data)
		if err != nil {
			return rosterFromError(err, "invalid_roster").print()
		}
		kid := roster.KeyID(priv.Public().(ed25519.PublicKey))
		foundKey := false
		for _, k := range r.SigningKeys {
			if k.KID == kid {
				foundKey = true
				break
			}
		}
		if !foundKey {
			return rosterFail(1, "unknown_kid", "signing key is not in signing_keys").print()
		}
		for _, s := range r.Signatures {
			if s.KID == kid {
				return rosterFail(1, "already_signed", "this kid has already signed").print()
			}
		}
		if err := roster.SignRoster(r, priv); err != nil {
			return rosterFromError(err, "sign_failed").print()
		}
		outBytes, err := roster.CanonicalRosterBytes(r)
		if err != nil {
			return rosterFromError(err, "invalid_roster").print()
		}
		if f := rosterWriteNew(*out, outBytes, 0o600); f != nil {
			return f.print()
		}
		return 0
	}
	if *draftPath == "" {
		return rosterUsage("first signer requires --draft DRAFT and --prev ROSTER or --seq N")
	}
	if *prevPath == "" && *seqFlag == 0 {
		return rosterUsage("first signer requires --prev ROSTER or --seq N")
	}
	if *prevPath != "" && *seqFlag != 0 {
		return rosterUsage("--prev and --seq are mutually exclusive")
	}
	var seq int64
	var prevRoster *roster.Roster
	if *prevPath != "" {
		prevData, f := rosterReadFile(*prevPath)
		if f != nil {
			return f.print()
		}
		prev, err := roster.ParseRoster(prevData)
		if err != nil {
			return rosterFromError(err, "invalid_roster").print()
		}
		if prev.Seq >= roster.MaxSequence {
			return rosterFail(1, "schema", "sequence number exhausted").print()
		}
		prevRoster = prev
		seq = prev.Seq + 1
	} else {
		seq = *seqFlag
	}
	if seq < 1 || seq > roster.MaxSequence {
		return rosterFail(1, "schema", "seq out of range").print()
	}
	validFor, err := parseRosterDuration(*validForStr)
	if err != nil {
		return rosterFail(1, "invalid_duration", err.Error()).print()
	}
	if validFor <= 0 || validFor > roster.MaxValidity {
		return rosterFail(1, "schema", "roster validity must be positive and at most 90 days").print()
	}
	d, f := rosterLoadDraft(*draftPath)
	if f != nil {
		return f.print()
	}
	if prevRoster != nil {
		if err := d.ApplyPreviousRoster(prevRoster); err != nil {
			return rosterFromError(err, "invalid_draft").print()
		}
	}
	r, err := d.BuildRoster(seq, time.Now().UTC(), validFor)
	if err != nil {
		return rosterFromError(err, "invalid_draft").print()
	}
	if prevRoster != nil {
		if err := roster.ValidateSuccessorHistory(prevRoster, r); err != nil {
			return rosterFromError(err, "invalid_roster").print()
		}
	}
	if err := roster.SignRoster(r, priv); err != nil {
		return rosterFromError(err, "sign_failed").print()
	}
	outBytes, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		return rosterFromError(err, "invalid_roster").print()
	}
	if f := rosterWriteNew(*out, outBytes, 0o600); f != nil {
		return f.print()
	}
	return 0
}

type verifyInputs struct {
	roster  *roster.Roster
	snap    *roster.Snapshot
	fileSum string
}

func rosterLoadVerifiedRoster(pos []string, anchorPath string, prevPaths []string, at time.Time, skew time.Duration, allowSelfAnchoredPrev bool) (*roster.Snapshot, string, *cliFailure) {
	if len(pos) != 1 {
		return nil, "", rosterFail(2, "usage", "expected exactly one roster file argument")
	}
	data, f := rosterReadFile(pos[0])
	if f != nil {
		return nil, "", f
	}
	if skew <= 0 {
		return nil, "", rosterFail(2, "usage", "--skew must be positive")
	}
	var anchor *roster.Anchor
	if anchorPath != "" {
		anchorData, f := rosterReadFile(anchorPath)
		if f != nil {
			return nil, "", f
		}
		a, err := roster.ParseAnchor(anchorData)
		if err != nil {
			return nil, "", rosterFail(1, roster.CodeNoAnchor, "anchor file is missing or malformed")
		}
		anchor = a
	}
	var verifier *roster.Verifier
	if anchor != nil {
		verifier = roster.NewVerifier(anchor, skew, nil)
	} else if len(prevPaths) > 0 && allowSelfAnchoredPrev {
		firstData, f := rosterReadFile(prevPaths[0])
		if f != nil {
			return nil, "", f
		}
		firstRoster, err := roster.ParseRoster(firstData)
		if err != nil {
			return nil, "", rosterFromError(err, "invalid_roster")
		}
		selfAnchor := &roster.Anchor{
			Version: 1, Threshold: firstRoster.Threshold,
			SigningKeys: append([]roster.SigningKey(nil), firstRoster.SigningKeys...),
		}
		verifier = roster.NewVerifier(selfAnchor, skew, nil)
	} else {
		return nil, "", rosterFail(2, "usage", "verification requires --anchor or --prev")
	}
	verifier.Now = func() time.Time { return at }
	if anchor == nil && len(prevPaths) > 0 && allowSelfAnchoredPrev {
		firstData, f := rosterReadFile(prevPaths[0])
		if f != nil {
			return nil, "", f
		}
		if _, err := verifier.AcceptHistorical(firstData); err != nil {
			return nil, "", rosterFail(1, roster.ErrorCode(err), "previous roster refused: "+roster.ErrorCode(err))
		}
		prevPaths = prevPaths[1:]
	}
	for _, p := range prevPaths {
		pd, f := rosterReadFile(p)
		if f != nil {
			return nil, "", f
		}
		if _, err := verifier.AcceptHistorical(pd); err != nil {
			code := roster.ErrorCode(err)
			if code == "" {
				code = "invalid_roster"
			}
			return nil, "", rosterFail(1, code, "previous roster refused: "+code)
		}
	}
	snap, err := verifier.Accept(data)
	if err != nil {
		var re *roster.Error
		if errors.As(err, &re) && re.Code == roster.CodeThresholdNotMet {
			return nil, "", &cliFailure{exit: 1, code: roster.CodeThresholdNotMet, msg: "threshold not met", have: re.Have, need: re.Need}
		}
		code := roster.ErrorCode(err)
		if code == "" {
			code = "invalid_roster"
		}
		return nil, "", rosterFail(1, code, "")
	}
	sum := sha256.Sum256(data)
	return snap, hex.EncodeToString(sum[:]), nil
}

func rosterVerifyCLI(args []string) int {
	fs := newRosterFlagSet("verify")
	anchorPath := fs.String("anchor", "", "anchor JSON file")
	var prevPaths repeatFlag
	fs.Var(&prevPaths, "prev", "previous roster file, oldest first; repeatable")
	atStr := fs.String("at", "", "verifier clock timestamp (default: now)")
	skewStr := fs.String("skew", "60s", "verifier clock skew")
	partial := fs.Bool("partial", false, "report threshold shortfall as incomplete have/need")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 1 {
		return rosterUsage("verify requires ROSTER and --anchor or --prev")
	}
	if *anchorPath == "" && len(prevPaths) == 0 {
		return rosterUsage("verify requires --anchor FILE or --prev ROSTER")
	}
	at := time.Now().UTC()
	if strings.TrimSpace(*atStr) != "" {
		t, ok := roster.ParseTimestamp(strings.TrimSpace(*atStr))
		if !ok {
			return rosterUsage("invalid --at timestamp; expected YYYY-MM-DDTHH:MM:SSZ")
		}
		at = t
	}
	skew, err := parseRosterDuration(*skewStr)
	if err != nil || skew <= 0 {
		return rosterUsage("invalid --skew duration")
	}
	snap, sum, f := rosterLoadVerifiedRoster(pos, *anchorPath, prevPaths, at, skew, true)
	if f != nil {
		if f.exit == 1 && f.code != "usage" {
			if *partial && f.code == roster.CodeThresholdNotMet {
				fmt.Fprintf(os.Stdout, "incomplete %d/%d\n", f.have, f.need)
				return 1
			}
			fmt.Fprintf(os.Stdout, "refused: %s\n", f.code)
			return 1
		}
		return f.print()
	}
	fmt.Fprintf(os.Stdout, "accepted seq=%d sha256=%s\n", snap.Seq(), sum)
	return 0
}

func rosterExportAnchorCLI(args []string) int {
	fs := newRosterFlagSet("export-anchor")
	rosterPath := fs.String("roster", "", "verified roster file")
	anchorPath := fs.String("anchor", "", "anchor JSON file for verification")
	var prevPaths repeatFlag
	fs.Var(&prevPaths, "prev", "previous roster file, oldest first; repeatable")
	out := fs.String("out", "", "new anchor output file")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 0 || *rosterPath == "" || *out == "" || (*anchorPath == "" && len(prevPaths) == 0) {
		return rosterUsage("export-anchor requires --roster ROSTER (--anchor FILE | --prev ROSTER...) --out FILE")
	}
	snap, _, f := rosterLoadVerifiedRoster([]string{*rosterPath}, *anchorPath, prevPaths, time.Now().UTC(), 60*time.Second, true)
	if f != nil {
		return f.print()
	}
	anchor := roster.AnchorFromSnapshot(snap)
	data, err := roster.CanonicalAnchorBytes(anchor)
	if err != nil {
		return rosterFromError(err, "invalid_anchor").print()
	}
	if f := rosterWriteNew(*out, data, 0o600); f != nil {
		return f.print()
	}
	return 0
}

func rosterVectorsCLI(args []string) int {
	if len(args) != 1 {
		return rosterUsage("vectors requires DIR")
	}
	results, err := vectors.RunDir(args[0])
	if err != nil {
		return rosterFail(1, "vectors", err.Error()).print()
	}
	ok := true
	for _, r := range results {
		fmt.Fprintln(os.Stdout, vectors.FormatResult(r))
		if !r.Passed {
			ok = false
		}
	}
	if !ok {
		return 1
	}
	return 0
}

func rosterListCLI(args []string) int {
	fs := newRosterFlagSet("list")
	anchorPath := fs.String("anchor", "", "anchor JSON file")
	var prevPaths repeatFlag
	fs.Var(&prevPaths, "prev", "previous roster file, oldest first; repeatable")
	unverified := fs.Bool("unverified", false, "skip signature verification")
	kind := fs.String("kind", "all", "nodes|agents|holders|credentials|revoked|signers or all")
	jsonOut := fs.Bool("json", false, "emit a JSON array")
	pos, err := parseRosterFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 1 {
		return rosterUsage("list requires ROSTER")
	}
	validKinds := map[string]bool{"all": true, "nodes": true, "agents": true, "holders": true, "credentials": true, "revoked": true, "signers": true}
	if !validKinds[*kind] {
		return rosterUsage("invalid --kind")
	}
	if !*unverified && *anchorPath == "" && len(prevPaths) == 0 {
		return rosterUsage("list requires --anchor, --prev, or --unverified")
	}
	var snap *roster.Snapshot
	if *unverified {
		data, f := rosterReadFile(pos[0])
		if f != nil {
			return f.print()
		}
		r, err := roster.ParseRoster(data)
		if err != nil {
			return rosterFromError(err, "invalid_roster").print()
		}
		s, err := roster.NewSnapshotFromRoster(r)
		if err != nil {
			return rosterFromError(err, "invalid_roster").print()
		}
		snap = s
	} else {
		s, _, f := rosterLoadVerifiedRoster(pos, *anchorPath, prevPaths, time.Now().UTC(), 60*time.Second, true)
		if f != nil {
			if f.exit == 1 {
				fmt.Fprintf(os.Stdout, "refused: %s\n", f.code)
				return 1
			}
			return f.print()
		}
		snap = s
	}
	prefix := ""
	if *unverified {
		prefix = "UNVERIFIED "
	}
	if *jsonOut {
		items := buildListJSON(snap, *kind)
		if *unverified {
			for _, item := range items {
				item["unverified"] = true
			}
		}
		data, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return rosterFail(1, "encode", err.Error()).print()
		}
		fmt.Fprintln(os.Stdout, string(data))
		return 0
	}
	for _, line := range buildListLines(snap, *kind) {
		fmt.Fprintln(os.Stdout, prefix+line)
	}
	return 0
}

func buildListLines(s *roster.Snapshot, kind string) []string {
	var lines []string
	addKind := func(k string) bool { return kind == "all" || kind == k }
	if addKind("nodes") {
		for _, n := range s.Nodes() {
			listen := "-"
			if n.HasListen {
				listen = n.Listen
			}
			lines = append(lines, fmt.Sprintf("node %s %s roles=%s listen=%s pins=%s",
				n.ID, n.Key, strings.Join(n.Roles, ","), listen, strings.Join(n.TLSSPKISHA256, ",")))
		}
	}
	if addKind("agents") {
		for _, a := range s.Agents() {
			lines = append(lines, fmt.Sprintf("agent %s node=%s holders=%s",
				a.ID, a.Node, strings.Join(a.Holders, ",")))
		}
	}
	if addKind("holders") {
		for _, a := range s.Agents() {
			for _, h := range a.Holders {
				lines = append(lines, fmt.Sprintf("holder %s %s", a.ID, h))
			}
		}
	}
	if addKind("credentials") {
		for _, c := range s.Credentials() {
			lines = append(lines, fmt.Sprintf("credential %s node=%s scope=%s agents=%s holder_for=%s not_before=%s not_after=%s",
				c.ID, c.Node, c.Scope, strings.Join(c.Agents, ","), strings.Join(c.HolderFor, ","),
				roster.FormatTimestamp(c.NotBefore), roster.FormatTimestamp(c.NotAfter)))
		}
	}
	if addKind("revoked") {
		for _, rk := range s.RevokedKeys() {
			lines = append(lines, fmt.Sprintf("revoked-key %s seq=%d", rk.Key, rk.Seq))
		}
		for _, rc := range s.RevokedCredentials() {
			lines = append(lines, fmt.Sprintf("revoked-credential %s seq=%d", rc.ID, rc.Seq))
		}
	}
	if addKind("signers") {
		for _, k := range s.SigningKeys() {
			lines = append(lines, fmt.Sprintf("signer %s %s threshold=%d", k.KID, k.Key, s.Threshold()))
		}
	}
	return lines
}

func buildListJSON(s *roster.Snapshot, kind string) []map[string]any {
	out := []map[string]any{}
	addKind := func(k string) bool { return kind == "all" || kind == k }
	if addKind("nodes") {
		for _, n := range s.Nodes() {
			item := map[string]any{
				"kind": "node", "id": n.ID, "key": n.Key, "roles": n.Roles,
				"tls_spki_sha256": n.TLSSPKISHA256,
			}
			if n.HasListen {
				item["listen"] = n.Listen
			}
			out = append(out, item)
		}
	}
	if addKind("agents") {
		for _, a := range s.Agents() {
			out = append(out, map[string]any{"kind": "agent", "id": a.ID, "node": a.Node, "holders": a.Holders})
		}
	}
	if addKind("holders") {
		for _, a := range s.Agents() {
			for _, h := range a.Holders {
				out = append(out, map[string]any{"kind": "holder", "agent": a.ID, "node": h})
			}
		}
	}
	if addKind("credentials") {
		for _, c := range s.Credentials() {
			out = append(out, map[string]any{
				"kind": "credential", "id": c.ID, "node": c.Node, "scope": c.Scope,
				"agents": c.Agents, "holder_for": c.HolderFor,
				"not_before": roster.FormatTimestamp(c.NotBefore),
				"not_after":  roster.FormatTimestamp(c.NotAfter),
			})
		}
	}
	if addKind("revoked") {
		for _, rk := range s.RevokedKeys() {
			out = append(out, map[string]any{"kind": "revoked-key", "key": rk.Key, "seq": rk.Seq})
		}
		for _, rc := range s.RevokedCredentials() {
			out = append(out, map[string]any{"kind": "revoked-credential", "id": rc.ID, "seq": rc.Seq})
		}
	}
	if addKind("signers") {
		for _, k := range s.SigningKeys() {
			out = append(out, map[string]any{"kind": "signer", "kid": k.KID, "key": k.Key, "threshold": s.Threshold()})
		}
	}
	return out
}
