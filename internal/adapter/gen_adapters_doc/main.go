// Command gen_adapters_doc regenerates the adapter message reference tables in
// docs/adapters.md from internal/endpoint/fields.go and the adapter protocol
// message definitions.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

func main() {
	out := flag.String("out", "../../docs/adapters.md", "path to the adapter guide")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "gen_adapters_doc: unexpected arguments: %v\n", flag.Args())
		os.Exit(2)
	}
	doc, err := os.ReadFile(*out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen_adapters_doc: reading %s: %v\n", *out, err)
		os.Exit(1)
	}
	updated, err := adapter.UpdateAdapterTables(doc)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen_adapters_doc: generating tables: %v\n", err)
		os.Exit(1)
	}
	info, err := os.Stat(*out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen_adapters_doc: stat %s: %v\n", *out, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, updated, info.Mode().Perm()); err != nil {
		fmt.Fprintf(os.Stderr, "gen_adapters_doc: writing %s: %v\n", *out, err)
		os.Exit(1)
	}
}
