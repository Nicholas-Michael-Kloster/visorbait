// visorbait - canonical honeypot intelligence for AI/ML infra scanners.
//
// Subscriber model: maintain a shared signature DB of known honeypot
// fleets. Any recon tool checks a candidate's response body / IP / ASN
// against the DB before promoting it to a verified finding. Saves
// every operator from re-discovering the same bait.
//
// Inverse of VirusTotal: instead of "is this malware?", "is this fake
// infrastructure pretending to be the thing I am scanning for?"
package main

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed data/fleets.json
var embeddedFleets embed.FS

// Fleet describes a known honeypot family.
type Fleet struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Markers     []string `json:"markers"`      // substrings that, if 2+ appear, identify the fleet
	BodyHashes  []string `json:"body_hashes"`  // exact sha256 of known bait bodies
	ASNs        []string `json:"asns"`         // ASNs predominantly used by this fleet
	IPs         []string `json:"ips"`          // confirmed honeypot IPs (specific snapshots)
	Source      string   `json:"source"`       // who codified this entry
	Codified    string   `json:"codified"`     // ISO date
}

// DB is the in-memory signature database.
type DB struct {
	Fleets   []Fleet `json:"fleets"`
	Version  string  `json:"version"`
	Updated  string  `json:"updated"`
}

// Match is the result of classifying one input.
type Match struct {
	Fleet      string   `json:"fleet"`
	Confidence string   `json:"confidence"` // "high", "medium", "low", ""
	Reasons    []string `json:"reasons"`
}

// ----------- DB loading -----------

func dbPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".visorbait", "fleets.json")
}

func loadDB() (*DB, error) {
	// Prefer user-local override; fall back to embedded.
	if data, err := os.ReadFile(dbPath()); err == nil {
		var db DB
		if e := json.Unmarshal(data, &db); e == nil {
			return &db, nil
		}
	}
	data, err := embeddedFleets.ReadFile("data/fleets.json")
	if err != nil {
		return nil, err
	}
	var db DB
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, err
	}
	return &db, nil
}

func saveDB(db *DB) error {
	p := dbPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}

// ----------- classifier core -----------

// Classify a body and an optional IP/ASN against the DB.
// Returns nil if nothing matches.
func classify(db *DB, body, ip, asn string) *Match {
	if body == "" && ip == "" && asn == "" {
		return nil
	}
	hash := ""
	if body != "" {
		sum := sha256.Sum256([]byte(body))
		hash = hex.EncodeToString(sum[:])
	}
	for _, f := range db.Fleets {
		var reasons []string
		// body sha256 exact match -> high
		for _, h := range f.BodyHashes {
			if hash != "" && strings.EqualFold(h, hash) {
				reasons = append(reasons, "body-hash-exact")
			}
		}
		// markers: count substring hits in body
		if body != "" && len(f.Markers) > 0 {
			hits := 0
			for _, m := range f.Markers {
				if strings.Contains(body, m) {
					hits++
				}
			}
			if hits >= 2 {
				reasons = append(reasons, fmt.Sprintf("markers=%d/%d", hits, len(f.Markers)))
			}
		}
		// IP list
		for _, fip := range f.IPs {
			if ip != "" && ip == fip {
				reasons = append(reasons, "ip-known")
			}
		}
		// ASN
		for _, fasn := range f.ASNs {
			if asn != "" && strings.EqualFold(asn, fasn) {
				reasons = append(reasons, "asn-match")
			}
		}
		if len(reasons) == 0 {
			continue
		}
		conf := "low"
		if contains(reasons, "body-hash-exact") || contains(reasons, "ip-known") {
			conf = "high"
		} else if contains(reasons, "markers=") {
			conf = "medium"
		}
		return &Match{Fleet: f.Name, Confidence: conf, Reasons: reasons}
	}
	return nil
}

func contains(arr []string, prefix string) bool {
	for _, s := range arr {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// ----------- subcommands -----------

func cmdClassify(args []string) {
	fs := flag.NewFlagSet("classify", flag.ExitOnError)
	bodyFile := fs.String("body-file", "", "read body from file (use - for stdin)")
	bodyStr := fs.String("body", "", "body string (alternative to -body-file)")
	ip := fs.String("ip", "", "candidate IP")
	asn := fs.String("asn", "", "candidate ASN, e.g. AS63949")
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Parse(args)

	body := *bodyStr
	if *bodyFile == "-" {
		b, _ := io.ReadAll(os.Stdin)
		body = string(b)
	} else if *bodyFile != "" {
		b, err := os.ReadFile(*bodyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read fail:", err)
			os.Exit(2)
		}
		body = string(b)
	}

	db, err := loadDB()
	if err != nil {
		fmt.Fprintln(os.Stderr, "load fail:", err)
		os.Exit(2)
	}
	m := classify(db, body, *ip, *asn)
	if *jsonOut {
		if m == nil {
			fmt.Println("null")
		} else {
			b, _ := json.Marshal(m)
			fmt.Println(string(b))
		}
		return
	}
	if m == nil {
		fmt.Println("no match")
		os.Exit(1) // useful for `if visorbait classify` shell pattern
	}
	fmt.Printf("HONEYPOT %s [%s]  reasons: %s\n",
		m.Fleet, m.Confidence, strings.Join(m.Reasons, ", "))
}

func cmdCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	url := fs.String("url", "", "URL to fetch + classify (single GET)")
	timeout := fs.Duration("timeout", 8*time.Second, "HTTP timeout")
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Parse(args)

	if *url == "" {
		fmt.Fprintln(os.Stderr, "need -url")
		os.Exit(2)
	}
	client := &http.Client{Timeout: *timeout}
	req, _ := http.NewRequest("GET", *url, nil)
	req.Header.Set("User-Agent", "visorbait/0.1")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fetch fail:", err)
		os.Exit(2)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	host := req.URL.Hostname()
	ip := ""
	if addrs, _ := net.LookupHost(host); len(addrs) > 0 {
		ip = addrs[0]
	}
	db, _ := loadDB()
	m := classify(db, string(b), ip, "")
	if *jsonOut {
		out := map[string]any{
			"url": *url, "status": resp.StatusCode,
			"ip": ip, "match": m,
		}
		bb, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(bb))
		return
	}
	if m == nil {
		fmt.Printf("%s -> %d  no honeypot match (ip=%s)\n", *url, resp.StatusCode, ip)
		return
	}
	fmt.Printf("%s -> %d  HONEYPOT %s [%s]  reasons: %s\n",
		*url, resp.StatusCode, m.Fleet, m.Confidence,
		strings.Join(m.Reasons, ", "))
}

func cmdList(args []string) {
	db, err := loadDB()
	if err != nil {
		fmt.Fprintln(os.Stderr, "load fail:", err)
		os.Exit(2)
	}
	fmt.Printf("visorbait DB version=%s updated=%s  %d fleet(s)\n\n",
		db.Version, db.Updated, len(db.Fleets))
	sort.Slice(db.Fleets, func(i, j int) bool { return db.Fleets[i].Name < db.Fleets[j].Name })
	for _, f := range db.Fleets {
		fmt.Printf("  %s\n", f.Name)
		fmt.Printf("    %s\n", f.Description)
		fmt.Printf("    markers=%d  body_hashes=%d  ips=%d  asns=%d\n",
			len(f.Markers), len(f.BodyHashes), len(f.IPs), len(f.ASNs))
		fmt.Printf("    source=%s codified=%s\n\n", f.Source, f.Codified)
	}
}

func cmdSeed(args []string) {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	bodyFile := fs.String("body-file", "", "body file containing the bait response")
	name := fs.String("name", "", "fleet name (e.g. AS63949)")
	desc := fs.String("desc", "", "short description")
	markers := fs.String("markers", "", "comma-separated marker substrings")
	source := fs.String("source", "", "who codified this entry")
	fs.Parse(args)

	if *name == "" || *bodyFile == "" {
		fmt.Fprintln(os.Stderr, "need -name and -body-file")
		os.Exit(2)
	}
	body, err := os.ReadFile(*bodyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read fail:", err)
		os.Exit(2)
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])

	db, _ := loadDB()
	if db == nil {
		db = &DB{Version: "0", Updated: time.Now().UTC().Format("2006-01-02")}
	}
	var ms []string
	if *markers != "" {
		for _, m := range strings.Split(*markers, ",") {
			ms = append(ms, strings.TrimSpace(m))
		}
	}
	entry := Fleet{
		Name: *name, Description: *desc,
		Markers: ms, BodyHashes: []string{hash},
		Source: *source, Codified: time.Now().UTC().Format("2006-01-02"),
	}
	db.Fleets = append(db.Fleets, entry)
	db.Updated = time.Now().UTC().Format("2006-01-02")
	if err := saveDB(db); err != nil {
		fmt.Fprintln(os.Stderr, "save fail:", err)
		os.Exit(2)
	}
	fmt.Printf("seeded %s (hash=%s) into %s\n", *name, hash, dbPath())
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: visorbait {classify|check|list|seed} [args]")
		fmt.Println("")
		fmt.Println("  classify  - classify a body / ip / asn against the signature DB")
		fmt.Println("  check     - GET a URL and classify the response")
		fmt.Println("  list      - show known honeypot fleets")
		fmt.Println("  seed      - add a new fleet from a captured bait body")
		os.Exit(0)
	}
	switch os.Args[1] {
	case "classify":
		cmdClassify(os.Args[2:])
	case "check":
		cmdCheck(os.Args[2:])
	case "list":
		cmdList(os.Args[2:])
	case "seed":
		cmdSeed(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", os.Args[1])
		os.Exit(2)
	}
}
