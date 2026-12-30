package adapter

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

// Documentation markers delimit the generated section of docs/adapters.md.
const (
	AdapterTablesBegin = "<!-- BEGIN GENERATED ADAPTER TABLES -->"
	AdapterTablesEnd   = "<!-- END GENERATED ADAPTER TABLES -->"
)

var adapterMessageTypes = []string{
	"hello",
	"heartbeat",
	"progress",
	"runtime",
	"summary",
	"work_items",
	"operator",
}

func messageStructType(typ string) reflect.Type {
	switch typ {
	case "hello":
		return reflect.TypeOf(Hello{})
	case "heartbeat":
		return reflect.TypeOf(Heartbeat{})
	case "progress":
		return reflect.TypeOf(Progress{})
	case "runtime":
		return reflect.TypeOf(Runtime{})
	case "summary":
		return reflect.TypeOf(Summary{})
	case "work_items":
		return reflect.TypeOf(WorkItems{})
	case "operator":
		return reflect.TypeOf(Operator{})
	default:
		return nil
	}
}

func jsonFieldName(field reflect.StructField) string {
	tag := field.Tag.Get("json")
	if tag == "" || tag == "-" {
		return ""
	}
	name := strings.Split(tag, ",")[0]
	if name == "" || name == "-" {
		return ""
	}
	return name
}

func messageFieldType(field reflect.StructField) string {
	ft := field.Type
	for ft.Kind() == reflect.Pointer {
		ft = ft.Elem()
	}
	switch ft.Kind() {
	case reflect.String:
		return "string"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "integer"
	case reflect.Slice:
		elem := ft.Elem()
		for elem.Kind() == reflect.Pointer {
			elem = elem.Elem()
		}
		if elem.Kind() == reflect.String {
			return "array of strings"
		}
		return "array"
	default:
		return ft.String()
	}
}

// RenderAdapterTables generates the message reference tables from the endpoint
// field table, the adapter protocol message definitions and the protocol
// limits in protocol.go.
func RenderAdapterTables() (string, error) {
	return renderAdapterTables(protocolDocLimits())
}

// renderAdapterTables is RenderAdapterTables with explicit protocol limits so
// tests can verify that a schema constraint change invalidates stale docs.
func renderAdapterTables(limits adapterDocLimits) (string, error) {
	specs := make(map[string]endpoint.FieldSpec)
	for _, spec := range endpoint.FieldSpecs() {
		specs[spec.Path] = spec
	}
	docsByMessage := make(map[string]map[string]messageFieldDoc)
	for _, doc := range adapterMessageFieldDocs {
		if docsByMessage[doc.Message] == nil {
			docsByMessage[doc.Message] = make(map[string]messageFieldDoc)
		}
		if _, dup := docsByMessage[doc.Message][doc.Name]; dup {
			return "", fmt.Errorf("duplicate adapter field doc %s.%s", doc.Message, doc.Name)
		}
		docsByMessage[doc.Message][doc.Name] = doc
	}
	knownMessages := make(map[string]bool, len(adapterMessageTypes))
	for _, typ := range adapterMessageTypes {
		knownMessages[typ] = true
	}
	for typ := range docsByMessage {
		if !knownMessages[typ] {
			return "", fmt.Errorf("adapter field doc for unknown message %q", typ)
		}
	}

	var b strings.Builder
	for idx, typ := range adapterMessageTypes {
		if idx > 0 {
			b.WriteString("\n")
		}
		rt := messageStructType(typ)
		if rt == nil {
			return "", fmt.Errorf("no struct for adapter message %q", typ)
		}
		meta := docsByMessage[typ]
		seen := make(map[string]bool)
		fmt.Fprintf(&b, "### `%s`\n\n", typ)
		if desc := adapterMessageDescription(typ, limits); desc != "" {
			fmt.Fprintf(&b, "%s\n\n", desc)
		}
		if signal, ok := SignalForMessageType(typ); ok {
			fmt.Fprintf(&b, "Declared signal: `%s`.\n\n", signal)
		}
		b.WriteString("| Member | Type | Required | Limit | Snapshot field | Level | Notes |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		structFields := make(map[string]bool)
		for i := 0; i < rt.NumField(); i++ {
			field := rt.Field(i)
			wireName := jsonFieldName(field)
			if wireName == "" {
				continue
			}
			structFields[wireName] = true
			doc, ok := meta[wireName]
			if !ok {
				return "", fmt.Errorf("adapter message %s field %q has no documentation entry", typ, wireName)
			}
			seen[wireName] = true
			snapshotField := "-"
			level := "-"
			if doc.SnapshotPath != "" && doc.SnapshotPath != "-" {
				spec, ok := specs[doc.SnapshotPath]
				if !ok {
					return "", fmt.Errorf("adapter field %s.%s maps to unknown snapshot field %q", typ, wireName, doc.SnapshotPath)
				}
				snapshotField = "`" + doc.SnapshotPath + "`"
				level = fmt.Sprintf("%s (%d)", spec.Level.String(), int(spec.Level))
			}
			required := "no"
			if doc.Required {
				required = "yes"
			}
			var notes []string
			if len(doc.Aliases) > 0 {
				for _, alias := range doc.Aliases {
					notes = append(notes, fmt.Sprintf("alias `%s`", alias))
				}
			}
			if doc.Note != "" {
				notes = append(notes, doc.Note)
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s | %s |\n",
				wireName, messageFieldType(field), required, fieldLimitText(doc.Limit, limits),
				snapshotField, level, strings.Join(notes, "; "))
		}
		for name := range meta {
			if !structFields[name] {
				return "", fmt.Errorf("adapter field doc %s.%s does not exist on the protocol struct", typ, name)
			}
			if !seen[name] {
				return "", fmt.Errorf("adapter field %s.%s was not rendered", typ, name)
			}
		}
	}

	// Check that metadata aliases do not collide with documented fields.
	for typ, meta := range docsByMessage {
		for _, doc := range meta {
			for _, alias := range doc.Aliases {
				if _, exists := meta[alias]; exists {
					return "", fmt.Errorf("adapter field alias %s.%s collides with a documented field", typ, alias)
				}
			}
		}
	}

	if len(adapterHelloRejectionReasonDocs) > 0 {
		b.WriteString("\n### Whole-hello ingestion rejection reasons\n\n")
		b.WriteString("These ingestion-time reasons reject the whole `hello` message. The wire strings are part of the frozen version-1 contract; additive reasons do not change existing strings.\n\n")
		b.WriteString("| Wire `reason` | Rejected path | Trigger |\n")
		b.WriteString("|---|---|---|\n")
		for _, doc := range adapterHelloRejectionReasonDocs {
			fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", doc.Reason, doc.Path, doc.Trigger)
		}
	}
	return b.String(), nil
}

// UpdateAdapterTables replaces the generated section between the documentation
// markers and returns the resulting document.
func UpdateAdapterTables(doc []byte) ([]byte, error) {
	tables, err := RenderAdapterTables()
	if err != nil {
		return nil, err
	}
	return applyAdapterTables(doc, tables)
}

// applyAdapterTables replaces the generated section with tables.
func applyAdapterTables(doc []byte, tables string) ([]byte, error) {
	begin := []byte(AdapterTablesBegin)
	end := []byte(AdapterTablesEnd)
	beginIdx := bytes.Index(doc, begin)
	if beginIdx < 0 {
		return nil, fmt.Errorf("documentation missing %s marker", AdapterTablesBegin)
	}
	afterBegin := beginIdx + len(begin)
	endRel := bytes.Index(doc[afterBegin:], end)
	if endRel < 0 {
		return nil, fmt.Errorf("documentation missing %s marker", AdapterTablesEnd)
	}
	endIdx := afterBegin + endRel
	var out bytes.Buffer
	out.Write(doc[:afterBegin])
	out.WriteByte('\n')
	out.WriteString(strings.TrimRight(tables, "\n"))
	out.WriteByte('\n')
	out.Write(doc[endIdx:])
	return out.Bytes(), nil
}
