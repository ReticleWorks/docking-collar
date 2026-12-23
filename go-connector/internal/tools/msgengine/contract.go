package msgengine

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	subjectChars = 80
	pasteLines   = 40
)

var (
	tracks      = map[string]bool{"documents": true, "workspace": true, "datasets": true}
	viewerShare = map[string]string{"documents": "documents", "workspace": "workspace"}
	hostPath    = regexp.MustCompile(`/(?:Users|home|mnt|private|Volumes|srv|opt|var|tmp)/\S+`)
	numberStart = regexp.MustCompile(`(?i)^\W*(?:msg\s*)?#?\d`)
	reStart     = regexp.MustCompile(`(?i)^re:`)
	labels      = map[string][]string{"request": {"Ask:", "Done when:"}, "question": {"Question:", "Default:"}}
)

// Link is one reference in a body's Links: block.
type Link struct{ Ref, Track, Path string }

// links reads the Links: block: one reference per "- " line, written
// "<ref> — <what to read>".
func links(body, viewer string) []Link {
	var found []Link
	inside := false
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		if !inside {
			inside = strings.TrimSpace(line) == "Links:"
			continue
		}
		item := strings.TrimSpace(line)
		if !strings.HasPrefix(item, "- ") && !strings.HasPrefix(item, "* ") {
			if item != "" {
				break
			}
			continue
		}
		text := item[2:]
		if i := strings.Index(text, " — "); i >= 0 {
			text = text[:i]
		} else if i := strings.Index(text, " - "); i >= 0 {
			text = text[:i]
		}
		text = strings.Trim(strings.TrimSpace(text), "<>")
		if l, ok := reference(text, viewer); ok {
			found = append(found, l)
		}
	}
	return found
}

func reference(text, viewer string) (Link, bool) {
	name, path, colon := strings.Cut(text, ":")
	if colon && tracks[name] && path != "" {
		if strings.HasPrefix(path, "/") {
			return Link{}, false
		}
		if path == "" {
			return Link{}, false
		}
		return Link{text, name, path}, true
	}
	base := strings.TrimRight(viewer, "/")
	if base != "" && strings.HasPrefix(text, base+"/") {
		u, err := url.Parse(text[len(base):])
		if err != nil {
			return Link{}, false
		}
		share, rel, _ := strings.Cut(strings.TrimLeft(u.Path, "/"), "/")
		if track, ok := viewerShare[share]; ok && rel != "" {
			return Link{text, track, rel}, true
		}
	}
	return Link{}, false
}

// advice is plain-text guidance for a send; empty when the message already
// follows the contract.
func advice(kind, subject, body string, found []Link) []string {
	var out []string
	subject = strings.TrimSpace(subject)
	if n := len([]rune(subject)); n > subjectChars {
		out = append(out, fmt.Sprintf("subject is %d characters; keep it to %d or fewer (proposed default)", n, subjectChars))
	}
	if numberStart.MatchString(subject) {
		out = append(out, "subject starts with a number; lead with the action or fact and put message, issue or task numbers last in parentheses")
	}
	if reStart.MatchString(subject) {
		out = append(out, "subject starts with 'Re:'; the subject stays the same for the life of a thread, threading is reply_to")
	}
	for _, label := range labels[kind] {
		if !regexp.MustCompile("(?m)^" + regexp.QuoteMeta(label)).MatchString(body) {
			out = append(out, fmt.Sprintf("a %s body starts its lines with labels; no '%s' line found", kind, label))
		}
	}
	if kind == "answer" && !regexp.MustCompile("(?m)^Receipt:").MatchString(body) {
		out = append(out, "an answer carries 'Receipt:' (a link, id or readback)")
	}
	for _, loc := range hostPath.FindAllStringIndex(body, -1) {
		if loc[0] == 0 || !(isWordByte(body[loc[0]-1]) || strings.IndexByte("/.:~-", body[loc[0]-1]) >= 0) {
			out = append(out, "the body names a host path other clients cannot read; link the file as workspace:<path> or documents:<path> under Links:")
			break
		}
	}
	if lines := len(strings.Split(strings.TrimRight(body, "\n"), "\n")); body != "" && lines > pasteLines && len(found) == 0 && !strings.Contains(body, "Links:") {
		out = append(out, fmt.Sprintf("long body of %d lines with no Links:; store it in a file and link it (proposed default %d lines)", lines, pasteLines))
	}
	return out
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= 0x80
}

// validTopic is a topic, platform or card subject with only literal
// tokens, "*" and a trailing ">".
func validTopic(topic string) bool {
	parts := strings.Split(topic, ".")
	if len(parts) < 2 || topic == approvalWakeSubject {
		return false
	}
	for _, r := range topic {
		if r < 32 || r >= 127 && r <= 159 {
			return false
		}
	}
	switch parts[0] {
	case "topic", "platform", "card":
	default:
		return false
	}
	for i, p := range parts[1:] {
		last := i+1 == len(parts)-1
		switch {
		case p == ">" && last, p == "*":
		case p == "" || strings.ContainsAny(p, "*> \t\r\n\v\f"):
			return false
		}
	}
	return true
}
