package firewall

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/exokomodo/lysis/internal/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// SchemaIssue describes one schema validation violation with its RFC 6901 JSON pointer.
type SchemaIssue struct {
	JSONPointer string
	Message     string
}

var (
	compiledSchemasOnce sync.Once
	compiledSchemas     map[string]*jsonschema.Schema
	compiledSchemasErr  error
)

func loadCompiledSchemas() (map[string]*jsonschema.Schema, error) {
	compiledSchemasOnce.Do(func() {
		rawSchemas, err := schemas.LoadAll()
		if err != nil {
			compiledSchemasErr = fmt.Errorf("load embedded schemas: %w", err)
			return
		}

		c := jsonschema.NewCompiler()
		c.AssertFormat()
		out := make(map[string]*jsonschema.Schema, len(rawSchemas))

		for name, raw := range rawSchemas {
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				compiledSchemasErr = fmt.Errorf("unmarshal embedded schema %s: %w", name, err)
				return
			}
			url := "lysis://schemas/v1/" + name
			if err := c.AddResource(url, doc); err != nil {
				compiledSchemasErr = fmt.Errorf("register schema resource %s: %w", name, err)
				return
			}
		}

		for name := range rawSchemas {
			url := "lysis://schemas/v1/" + name
			s, err := c.Compile(url)
			if err != nil {
				compiledSchemasErr = fmt.Errorf("compile schema %s: %w", name, err)
				return
			}
			out[name] = s
		}
		compiledSchemas = out
	})
	return compiledSchemas, compiledSchemasErr
}

// ValidateAgainstSchema validates raw JSON bytes against an embedded Lysis v1 schema.
func ValidateAgainstSchema(schemaName string, raw []byte) ([]SchemaIssue, error) {
	all, err := loadCompiledSchemas()
	if err != nil {
		return nil, err
	}
	s, ok := all[schemaName]
	if !ok {
		return nil, fmt.Errorf("%w: %s", schemas.ErrUnknownSchema, schemaName)
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return []SchemaIssue{{
			JSONPointer: "/",
			Message:     fmt.Sprintf("invalid JSON: %v", err),
		}}, nil
	}

	if err := s.Validate(inst); err != nil {
		var ve *jsonschema.ValidationError
		if errors.As(err, &ve) {
			return flattenValidationErrors(ve), nil
		}
		return []SchemaIssue{{
			JSONPointer: "/",
			Message:     err.Error(),
		}}, nil
	}
	return nil, nil
}

func flattenValidationErrors(ve *jsonschema.ValidationError) []SchemaIssue {
	var issues []SchemaIssue
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			issues = append(issues, SchemaIssue{
				JSONPointer: formatJSONPointer(e.InstanceLocation),
				Message:     e.Error(),
			})
			return
		}
		for _, cause := range e.Causes {
			walk(cause)
		}
	}
	walk(ve)
	if len(issues) == 0 {
		issues = append(issues, SchemaIssue{
			JSONPointer: formatJSONPointer(ve.InstanceLocation),
			Message:     ve.Error(),
		})
	}
	return issues
}

func formatJSONPointer(parts []string) string {
	if len(parts) == 0 {
		return "/"
	}
	var b strings.Builder
	for _, p := range parts {
		b.WriteByte('/')
		escaped := strings.ReplaceAll(p, "~", "~0")
		escaped = strings.ReplaceAll(escaped, "/", "~1")
		b.WriteString(escaped)
	}
	return b.String()
}
