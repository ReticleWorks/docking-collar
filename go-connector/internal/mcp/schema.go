package mcp

import (
	"bytes"
	"encoding/json"
)

// Every MCP client validates inputSchema before it will use a server. Gemini
// and Antigravity reject an empty string among enum values, and Pydantic's
// ListToolsResult (Gateway, Worker) parks the whole server when a property
// schema is not an object. These rules hold for every advertised tool,
// whichever module registered it, so the catalog is normalized once here.

// sanitizeTools returns the tools with portable input schemas.
func sanitizeTools(tools []tool) []tool {
	for i := range tools {
		tools[i].InputSchema = portableSchema(tools[i].InputSchema)
	}
	return tools
}

func portableSchema(schema any) any {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if schema == nil || encoder.Encode(schema) != nil {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	var decoded any
	d := json.NewDecoder(&buffer)
	d.UseNumber()
	if d.Decode(&decoded) != nil {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	root, ok := decoded.(map[string]any)
	if !ok {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	if _, typed := root["type"]; !typed {
		root["type"] = "object"
	}
	if _, ok := root["properties"].(map[string]any); !ok {
		root["properties"] = map[string]any{}
	}
	return normalizeSchema(root, 0)
}

func normalizeSchema(node map[string]any, depth int) map[string]any {
	if depth > 32 {
		return node
	}
	if values, ok := node["enum"].([]any); ok {
		kept := make([]any, 0, len(values))
		dropped := false
		for _, value := range values {
			if value == "" {
				dropped = true
				continue
			}
			kept = append(kept, value)
		}
		if dropped {
			if len(kept) == 0 {
				delete(node, "enum")
			} else {
				node["enum"] = kept
			}
			if node["default"] == "" {
				delete(node, "default")
			}
		}
	}
	if properties, ok := node["properties"].(map[string]any); ok {
		for name, value := range properties {
			child, ok := value.(map[string]any)
			if !ok {
				// A bare string ("string", or a value a redactor substituted)
				// is not a schema. Advertise the permissive scalar instead.
				child = map[string]any{"type": "string"}
			}
			if !typedSchema(child) {
				child["type"] = inferredType(child)
			}
			properties[name] = normalizeSchema(child, depth+1)
		}
	}
	if items, ok := node["items"].(map[string]any); ok {
		if !typedSchema(items) {
			items["type"] = inferredType(items)
		}
		node["items"] = normalizeSchema(items, depth+1)
	}
	if extra, ok := node["additionalProperties"].(map[string]any); ok {
		node["additionalProperties"] = normalizeSchema(extra, depth+1)
	}
	for _, keyword := range []string{"anyOf", "oneOf", "allOf"} {
		if list, ok := node[keyword].([]any); ok {
			for i, entry := range list {
				if child, ok := entry.(map[string]any); ok {
					list[i] = normalizeSchema(child, depth+1)
				}
			}
		}
	}
	for _, keyword := range []string{"$defs", "definitions"} {
		if defs, ok := node[keyword].(map[string]any); ok {
			for name, entry := range defs {
				if child, ok := entry.(map[string]any); ok {
					defs[name] = normalizeSchema(child, depth+1)
				}
			}
		}
	}
	return node
}

// typedSchema reports a schema that already constrains its JSON type.
func typedSchema(node map[string]any) bool {
	for _, keyword := range []string{"type", "anyOf", "oneOf", "allOf", "$ref", "const", "enum"} {
		if _, ok := node[keyword]; ok {
			return true
		}
	}
	return false
}

func inferredType(node map[string]any) string {
	switch {
	case node["properties"] != nil || node["additionalProperties"] != nil:
		return "object"
	case node["items"] != nil:
		return "array"
	}
	return "string"
}
