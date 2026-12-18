// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package oracle

import (
	"encoding/json"
	"html"
	"strings"
)

// A11yProjectionSchemaVersion identifies canonical accessibility-tree JSON output.
const A11yProjectionSchemaVersion = "lysis.a11y-projection.v1"

// A11yControl describes one accessible form control inside an HTML form.
type A11yControl struct {
	Role      string `json:"role"`
	Name      string `json:"name,omitempty"`
	Label     string `json:"label,omitempty"`
	InputType string `json:"input_type,omitempty"`
	Required  bool   `json:"required,omitempty"`
}

// A11yForm describes one accessible HTML form and its controls.
type A11yForm struct {
	Name     string        `json:"name,omitempty"`
	Method   string        `json:"method"`
	Action   string        `json:"action"`
	Controls []A11yControl `json:"controls"`
}

// A11yHeading describes one accessible heading element (h1-h6 or role="heading").
type A11yHeading struct {
	Level int    `json:"level"`
	Text  string `json:"text"`
}

// A11yLink describes one accessible hyperlink.
type A11yLink struct {
	Text string `json:"text"`
	Href string `json:"href"`
}

// A11yLandmark describes one top-level or nested ARIA landmark region.
type A11yLandmark struct {
	Role string `json:"role"`
	Name string `json:"name,omitempty"`
}

// A11yNode is one semantic node in the projected accessibility hierarchy.
type A11yNode struct {
	Role     string     `json:"role"`
	Name     string     `json:"name,omitempty"`
	Level    int        `json:"level,omitempty"`
	Href     string     `json:"href,omitempty"`
	Method   string     `json:"method,omitempty"`
	Action   string     `json:"action,omitempty"`
	Children []A11yNode `json:"children,omitempty"`
}

// A11yTree is the deterministic, styling-free accessibility projection of an HTML document.
type A11yTree struct {
	Schema    string         `json:"schema"`
	Title     string         `json:"title,omitempty"`
	Landmarks []A11yLandmark `json:"landmarks"`
	Headings  []A11yHeading  `json:"headings"`
	Links     []A11yLink     `json:"links"`
	Forms     []A11yForm     `json:"forms"`
	Buttons   []string       `json:"buttons"`
	Tree      []A11yNode     `json:"tree"`
}

// ProjectDOMAccessibilityTree parses HTML into deterministic canonical accessibility-tree JSON,
// stripping CSS classes, inline styles, layout-only wrappers, scripts, and SVGs.
// It is idempotent when given an already-projected lysis.a11y-projection.v1 JSON document.
func ProjectDOMAccessibilityTree(input string) string {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return marshalA11yTree(emptyA11yTree())
	}
	if trimmed[0] == '{' {
		var existing map[string]any
		if err := json.Unmarshal([]byte(trimmed), &existing); err == nil {
			if s, ok := existing["schema"].(string); ok && s == A11yProjectionSchemaVersion {
				return canonicalizeJSONIfValid(trimmed)
			}
		}
	}
	tree := ParseHTMLAccessibilityTree(input)
	return marshalA11yTree(tree)
}

// ParseHTMLAccessibilityTree parses an HTML string into a structured, styling-free A11yTree.
func ParseHTMLAccessibilityTree(htmlStr string) A11yTree {
	root := parseHTMLDocument(htmlStr)
	tree := emptyA11yTree()

	labelsByFor := make(map[string]string)
	textByID := make(map[string]string)
	collectHTMLMetadata(root, &tree, labelsByFor, textByID)

	ctx := &a11yExtractCtx{
		tree:        &tree,
		labelsByFor: labelsByFor,
		textByID:    textByID,
	}
	tree.Tree = ctx.extractChildren(root, "")
	return tree
}

func emptyA11yTree() A11yTree {
	return A11yTree{
		Schema:    A11yProjectionSchemaVersion,
		Landmarks: []A11yLandmark{},
		Headings:  []A11yHeading{},
		Links:     []A11yLink{},
		Forms:     []A11yForm{},
		Buttons:   []string{},
		Tree:      []A11yNode{},
	}
}

func marshalA11yTree(tree A11yTree) string {
	raw, err := json.Marshal(tree)
	if err != nil {
		return "{}\n"
	}
	return canonicalizeJSONIfValid(string(raw))
}

// --- Lightweight zero-dependency HTML5-tolerant DOM parser ---

type htmlNode struct {
	isText   bool
	tag      string
	attrs    map[string]string
	text     string
	children []*htmlNode
}

var htmlVoidElements = map[string]bool{
	"area":   true,
	"base":   true,
	"br":     true,
	"col":    true,
	"embed":  true,
	"hr":     true,
	"img":    true,
	"input":  true,
	"link":   true,
	"meta":   true,
	"param":  true,
	"source": true,
	"track":  true,
	"wbr":    true,
}

var htmlRawIgnoredElements = map[string]bool{
	"script":   true,
	"style":    true,
	"noscript": true,
	"template": true,
	"svg":      true,
}

func parseHTMLDocument(src string) *htmlNode {
	root := &htmlNode{tag: "#document"}
	stack := []*htmlNode{root}
	n := len(src)
	i := 0

	for i < n {
		if src[i] != '<' {
			next := strings.IndexByte(src[i:], '<')
			var chunk string
			if next < 0 {
				chunk = src[i:]
				i = n
			} else {
				chunk = src[i : i+next]
				i += next
			}
			if chunk != "" {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, &htmlNode{
					isText: true,
					text:   html.UnescapeString(chunk),
				})
			}
			continue
		}

		// HTML comment: <!-- ... -->
		if strings.HasPrefix(src[i:], "<!--") {
			end := strings.Index(src[i+4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}

		// Doctype or processing instruction: <! ... > or <? ... >
		if i+1 < n && (src[i+1] == '!' || src[i+1] == '?') {
			end := strings.IndexByte(src[i:], '>')
			if end < 0 {
				break
			}
			i += end + 1
			continue
		}

		// Closing tag: </tag>
		if i+1 < n && src[i+1] == '/' {
			end := strings.IndexByte(src[i+2:], '>')
			if end < 0 {
				break
			}
			tagName := strings.ToLower(strings.TrimSpace(src[i+2 : i+2+end]))
			i += 2 + end + 1
			for idx := len(stack) - 1; idx >= 1; idx-- {
				if stack[idx].tag == tagName {
					stack = stack[:idx]
					break
				}
			}
			continue
		}

		// Opening tag: <tag ...>
		tagName, attrs, selfClosing, nextIdx, ok := parseHTMLStartTag(src, i)
		if !ok {
			i++
			continue
		}
		i = nextIdx

		if htmlRawIgnoredElements[tagName] {
			if !selfClosing {
				i = skipRawHTMLElement(src, i, tagName)
			}
			continue
		}

		elem := &htmlNode{
			tag:   tagName,
			attrs: attrs,
		}
		parent := stack[len(stack)-1]
		parent.children = append(parent.children, elem)

		if !selfClosing && !htmlVoidElements[tagName] {
			stack = append(stack, elem)
		}
	}

	return root
}

func parseHTMLStartTag(src string, start int) (string, map[string]string, bool, int, bool) {
	n := len(src)
	i := start + 1 // skip '<'
	for i < n && isHTMLSpace(src[i]) {
		i++
	}
	nameStart := i
	for i < n && isHTMLTagChar(src[i]) {
		i++
	}
	if i == nameStart {
		return "", nil, false, start + 1, false
	}
	tagName := strings.ToLower(src[nameStart:i])
	attrs := make(map[string]string)
	selfClosing := false

	for i < n {
		for i < n && isHTMLSpace(src[i]) {
			i++
		}
		if i >= n {
			break
		}
		if src[i] == '>' {
			i++
			return tagName, attrs, selfClosing, i, true
		}
		if src[i] == '/' {
			if i+1 < n && src[i+1] == '>' {
				selfClosing = true
				i += 2
				return tagName, attrs, selfClosing, i, true
			}
			i++
			continue
		}

		attrStart := i
		for i < n && !isHTMLSpace(src[i]) && src[i] != '=' && src[i] != '>' && src[i] != '/' {
			i++
		}
		attrName := strings.ToLower(src[attrStart:i])
		for i < n && isHTMLSpace(src[i]) {
			i++
		}

		attrVal := ""
		if i < n && src[i] == '=' {
			i++
			for i < n && isHTMLSpace(src[i]) {
				i++
			}
			if i < n && (src[i] == '"' || src[i] == '\'') {
				quote := src[i]
				i++
				valStart := i
				for i < n && src[i] != quote {
					i++
				}
				attrVal = html.UnescapeString(src[valStart:i])
				if i < n && src[i] == quote {
					i++
				}
			} else {
				valStart := i
				for i < n && !isHTMLSpace(src[i]) && src[i] != '>' {
					i++
				}
				attrVal = html.UnescapeString(src[valStart:i])
			}
		} else {
			attrVal = "true"
		}
		if attrName != "" {
			attrs[attrName] = attrVal
		}
	}

	return tagName, attrs, selfClosing, i, true
}

func skipRawHTMLElement(src string, start int, tagName string) int {
	lower := strings.ToLower(src[start:])
	needle := "</" + tagName
	idx := 0
	for idx < len(lower) {
		pos := strings.Index(lower[idx:], needle)
		if pos < 0 {
			return len(src)
		}
		abs := idx + pos + len(needle)
		if abs < len(lower) && (lower[abs] == '>' || isHTMLSpace(lower[abs])) {
			end := strings.IndexByte(lower[abs:], '>')
			if end < 0 {
				return len(src)
			}
			return start + abs + end + 1
		}
		idx = abs
	}
	return len(src)
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func isHTMLTagChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == ':'
}

// --- Accessibility Tree Extraction ---

func collectHTMLMetadata(node *htmlNode, tree *A11yTree, labelsByFor, textByID map[string]string) {
	if node == nil || node.isText {
		return
	}
	if node.tag == "title" && tree.Title == "" {
		tree.Title = collapseSpaces(nodeTextContent(node))
	}
	if id := strings.TrimSpace(node.attrs["id"]); id != "" {
		if txt := collapseSpaces(nodeTextContent(node)); txt != "" {
			textByID[id] = txt
		}
	}
	if node.tag == "label" {
		if forID := strings.TrimSpace(node.attrs["for"]); forID != "" {
			if txt := collapseSpaces(labelOwnText(node)); txt != "" {
				labelsByFor[forID] = txt
			}
		}
	}
	for _, ch := range node.children {
		collectHTMLMetadata(ch, tree, labelsByFor, textByID)
	}
}

type a11yExtractCtx struct {
	tree        *A11yTree
	labelsByFor map[string]string
	textByID    map[string]string
}

func (c *a11yExtractCtx) extractChildren(node *htmlNode, ancestorLabel string) []A11yNode {
	if node == nil {
		return nil
	}
	var out []A11yNode
	for _, ch := range node.children {
		if ch.isText {
			continue
		}
		out = append(out, c.extractNode(ch, ancestorLabel)...)
	}
	return out
}

func (c *a11yExtractCtx) extractNode(el *htmlNode, ancestorLabel string) []A11yNode {
	if el == nil || el.isText || isHiddenElement(el) {
		return nil
	}

	nextLabel := ancestorLabel
	if el.tag == "label" {
		if txt := collapseSpaces(labelOwnText(el)); txt != "" {
			nextLabel = txt
		}
	}

	role := resolveARIArole(el)
	if role == "" {
		// Transparent layout wrapper (div, span, p, head, body, label, etc.): lift semantic children.
		return c.extractChildren(el, nextLabel)
	}

	switch role {
	case "banner", "navigation", "main", "complementary", "contentinfo", "region", "search":
		name := c.accessibleName(el, nextLabel, false)
		c.tree.Landmarks = append(c.tree.Landmarks, A11yLandmark{
			Role: role,
			Name: name,
		})
		children := c.extractChildren(el, nextLabel)
		return []A11yNode{{
			Role:     role,
			Name:     name,
			Children: children,
		}}

	case "form":
		name := c.accessibleName(el, nextLabel, false)
		method := strings.ToUpper(strings.TrimSpace(el.attrs["method"]))
		if method == "" {
			method = "GET"
		}
		action := strings.TrimSpace(el.attrs["action"])
		if action == "" {
			action = "/"
		}
		controls := c.collectFormControls(el, nextLabel)
		c.tree.Forms = append(c.tree.Forms, A11yForm{
			Name:     name,
			Method:   method,
			Action:   action,
			Controls: controls,
		})
		c.tree.Landmarks = append(c.tree.Landmarks, A11yLandmark{
			Role: "form",
			Name: name,
		})
		children := c.extractChildren(el, nextLabel)
		return []A11yNode{{
			Role:     "form",
			Name:     name,
			Method:   method,
			Action:   action,
			Children: children,
		}}

	case "heading":
		level := headingLevel(el)
		text := c.accessibleName(el, nextLabel, true)
		c.tree.Headings = append(c.tree.Headings, A11yHeading{
			Level: level,
			Text:  text,
		})
		return []A11yNode{{
			Role:  "heading",
			Name:  text,
			Level: level,
		}}

	case "link":
		href := strings.TrimSpace(el.attrs["href"])
		text := c.accessibleName(el, nextLabel, true)
		c.tree.Links = append(c.tree.Links, A11yLink{
			Text: text,
			Href: href,
		})
		return []A11yNode{{
			Role: "link",
			Name: text,
			Href: href,
		}}

	case "button":
		name := c.buttonAccessibleName(el, nextLabel)
		if name != "" {
			c.tree.Buttons = append(c.tree.Buttons, name)
		}
		return []A11yNode{{
			Role: "button",
			Name: name,
		}}

	case "textbox", "searchbox", "checkbox", "radio", "combobox":
		label := c.controlLabel(el, nextLabel)
		name := label
		if name == "" {
			name = strings.TrimSpace(el.attrs["name"])
		}
		return []A11yNode{{
			Role: role,
			Name: name,
		}}

	case "article", "list", "listitem", "table":
		name := c.accessibleName(el, nextLabel, false)
		children := c.extractChildren(el, nextLabel)
		if len(children) == 0 && name == "" && (role == "listitem" || role == "article") {
			name = collapseSpaces(nodeTextContent(el))
		}
		return []A11yNode{{
			Role:     role,
			Name:     name,
			Children: children,
		}}

	default:
		name := c.accessibleName(el, nextLabel, false)
		children := c.extractChildren(el, nextLabel)
		return []A11yNode{{
			Role:     role,
			Name:     name,
			Children: children,
		}}
	}
}

func (c *a11yExtractCtx) collectFormControls(el *htmlNode, ancestorLabel string) []A11yControl {
	var controls []A11yControl
	var walk func(n *htmlNode, curLabel string)
	walk = func(n *htmlNode, curLabel string) {
		if n == nil || n.isText || isHiddenElement(n) {
			return
		}
		nextLabel := curLabel
		if n.tag == "label" {
			if txt := collapseSpaces(labelOwnText(n)); txt != "" {
				nextLabel = txt
			}
		}
		switch n.tag {
		case "input":
			inputType := strings.ToLower(strings.TrimSpace(n.attrs["type"]))
			if inputType == "" {
				inputType = "text"
			}
			if inputType == "hidden" {
				return
			}
			role := resolveARIArole(n)
			lbl := c.controlLabel(n, nextLabel)
			if role == "button" && lbl == "" {
				lbl = c.buttonAccessibleName(n, nextLabel)
			}
			_, req := n.attrs["required"]
			controls = append(controls, A11yControl{
				Role:      role,
				Name:      strings.TrimSpace(n.attrs["name"]),
				Label:     lbl,
				InputType: inputType,
				Required:  req,
			})
			return
		case "textarea":
			_, req := n.attrs["required"]
			controls = append(controls, A11yControl{
				Role:      "textbox",
				Name:      strings.TrimSpace(n.attrs["name"]),
				Label:     c.controlLabel(n, nextLabel),
				InputType: "textarea",
				Required:  req,
			})
			return
		case "select":
			_, req := n.attrs["required"]
			controls = append(controls, A11yControl{
				Role:      "combobox",
				Name:      strings.TrimSpace(n.attrs["name"]),
				Label:     c.controlLabel(n, nextLabel),
				InputType: "select",
				Required:  req,
			})
			return
		case "button":
			btnType := strings.ToLower(strings.TrimSpace(n.attrs["type"]))
			if btnType == "" {
				btnType = "submit"
			}
			controls = append(controls, A11yControl{
				Role:      "button",
				Name:      strings.TrimSpace(n.attrs["name"]),
				Label:     c.buttonAccessibleName(n, nextLabel),
				InputType: btnType,
			})
			return
		}
		for _, ch := range n.children {
			walk(ch, nextLabel)
		}
	}
	for _, ch := range el.children {
		walk(ch, ancestorLabel)
	}
	if controls == nil {
		return []A11yControl{}
	}
	return controls
}

func (c *a11yExtractCtx) accessibleName(el *htmlNode, ancestorLabel string, fallbackText bool) string {
	if v := collapseSpaces(el.attrs["aria-label"]); v != "" {
		return v
	}
	if labelledBy := strings.TrimSpace(el.attrs["aria-labelledby"]); labelledBy != "" {
		var parts []string
		for _, id := range strings.Fields(labelledBy) {
			if txt := c.textByID[id]; txt != "" {
				parts = append(parts, txt)
			}
		}
		if len(parts) > 0 {
			return collapseSpaces(strings.Join(parts, " "))
		}
	}
	if fallbackText {
		if txt := collapseSpaces(nodeTextContent(el)); txt != "" {
			return txt
		}
	}
	if title := collapseSpaces(el.attrs["title"]); title != "" {
		return title
	}
	if fallbackText && ancestorLabel != "" {
		return ancestorLabel
	}
	return ""
}

func (c *a11yExtractCtx) buttonAccessibleName(el *htmlNode, ancestorLabel string) string {
	if name := c.accessibleName(el, ancestorLabel, true); name != "" {
		return name
	}
	if val := collapseSpaces(el.attrs["value"]); val != "" {
		return val
	}
	if strings.EqualFold(el.attrs["type"], "submit") {
		return "Submit"
	}
	return ""
}

func (c *a11yExtractCtx) controlLabel(el *htmlNode, ancestorLabel string) string {
	if v := collapseSpaces(el.attrs["aria-label"]); v != "" {
		return v
	}
	if labelledBy := strings.TrimSpace(el.attrs["aria-labelledby"]); labelledBy != "" {
		var parts []string
		for _, id := range strings.Fields(labelledBy) {
			if txt := c.textByID[id]; txt != "" {
				parts = append(parts, txt)
			}
		}
		if len(parts) > 0 {
			return collapseSpaces(strings.Join(parts, " "))
		}
	}
	if id := strings.TrimSpace(el.attrs["id"]); id != "" {
		if txt := c.labelsByFor[id]; txt != "" {
			return txt
		}
	}
	if ancestorLabel != "" {
		return ancestorLabel
	}
	if ph := collapseSpaces(el.attrs["placeholder"]); ph != "" {
		return ph
	}
	return ""
}

func isHiddenElement(el *htmlNode) bool {
	if el == nil {
		return true
	}
	if _, hasHidden := el.attrs["hidden"]; hasHidden {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(el.attrs["aria-hidden"]), "true") {
		return true
	}
	if el.tag == "input" && strings.EqualFold(strings.TrimSpace(el.attrs["type"]), "hidden") {
		return true
	}
	return false
}

func resolveARIArole(el *htmlNode) string {
	if explicit := strings.ToLower(strings.TrimSpace(el.attrs["role"])); explicit != "" {
		if explicit == "none" || explicit == "presentation" {
			return ""
		}
		return explicit
	}
	switch el.tag {
	case "header":
		return "banner"
	case "nav":
		return "navigation"
	case "main":
		return "main"
	case "aside":
		return "complementary"
	case "footer":
		return "contentinfo"
	case "section":
		if strings.TrimSpace(el.attrs["aria-label"]) != "" || strings.TrimSpace(el.attrs["aria-labelledby"]) != "" {
			return "region"
		}
		return ""
	case "article":
		return "article"
	case "form":
		return "form"
	case "h1", "h2", "h3", "h4", "h5", "h6":
		return "heading"
	case "a":
		if strings.TrimSpace(el.attrs["href"]) != "" {
			return "link"
		}
		return ""
	case "button":
		return "button"
	case "input":
		switch strings.ToLower(strings.TrimSpace(el.attrs["type"])) {
		case "hidden":
			return ""
		case "submit", "button", "reset":
			return "button"
		case "checkbox":
			return "checkbox"
		case "radio":
			return "radio"
		case "search":
			return "searchbox"
		default:
			return "textbox"
		}
	case "textarea":
		return "textbox"
	case "select":
		return "combobox"
	case "ul", "ol":
		return "list"
	case "li":
		return "listitem"
	case "table":
		return "table"
	default:
		return ""
	}
}

func headingLevel(el *htmlNode) int {
	if len(el.tag) == 2 && el.tag[0] == 'h' && el.tag[1] >= '1' && el.tag[1] <= '6' {
		return int(el.tag[1] - '0')
	}
	if lvl := strings.TrimSpace(el.attrs["aria-level"]); len(lvl) == 1 && lvl[0] >= '1' && lvl[0] <= '6' {
		return int(lvl[0] - '0')
	}
	return 1
}

func nodeTextContent(node *htmlNode) string {
	if node == nil {
		return ""
	}
	if node.isText {
		return node.text
	}
	if isHiddenElement(node) {
		return ""
	}
	var b strings.Builder
	for _, ch := range node.children {
		txt := nodeTextContent(ch)
		if txt != "" {
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(txt)
		}
	}
	return b.String()
}

func labelOwnText(label *htmlNode) string {
	var b strings.Builder
	for _, ch := range label.children {
		if ch.isText {
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(ch.text)
			continue
		}
		if ch.tag == "input" || ch.tag == "textarea" || ch.tag == "select" || ch.tag == "button" {
			continue
		}
		if txt := labelOwnText(ch); txt != "" {
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(txt)
		}
	}
	return b.String()
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
