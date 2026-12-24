package redact

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	privateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	authWord   = regexp.MustCompile(`(?i)authorization`)
)

// redactLiterals removes private keys, authorization values and known secrets.
func redactLiterals(value string, secrets []string) string {
	replacement := "[redacted]"
	for _, secret := range secrets {
		if strings.Contains(replacement, secret) {
			replacement = ""
			break
		}
	}
	value = privateKey.ReplaceAllString(value, replacement)
	value = redactAuthorization(value, replacement)
	for _, secret := range secrets {
		value = strings.ReplaceAll(value, secret, replacement)
	}
	return value
}

func redactAuthorization(value, replacement string) string {
	var result strings.Builder
	for {
		match := authWord.FindStringIndex(value)
		if match == nil {
			result.WriteString(value)
			return result.String()
		}
		keyEnd := match[1]
		index := skipSpace(value, keyEnd)
		start := index
		for index < len(value) && value[index] == '\\' {
			index++
		}
		if index < len(value) && strings.ContainsRune("\"'", rune(value[index])) {
			index = skipSpace(value, index+1)
		} else {
			index = start
		}
		if index >= len(value) || value[index] != ':' && value[index] != '=' {
			result.WriteString(value[:keyEnd])
			value = value[keyEnd:]
			continue
		}
		index = skipSpace(value, index+1)
		result.WriteString(value[:index])
		value = value[index:]
		if value == "" || strings.ContainsRune("\n,\r", rune(value[0])) {
			continue
		}

		quoteAt := 0
		for quoteAt < len(value) && value[quoteAt] == '\\' {
			quoteAt++
		}
		if quoteAt < len(value) && strings.ContainsRune("\"'", rune(value[quoteAt])) {
			quote := value[quoteAt]
			result.WriteString(value[:quoteAt+1])
			result.WriteString(replacement)
			value = value[quoteAt+1:]
			slashes, closed := 0, false
			for i := 0; i < len(value); i++ {
				if value[i] == '\\' {
					slashes++
					continue
				}
				if value[i] == quote && (quoteAt == 0 && slashes%2 == 0 || quoteAt > 0 && slashes == quoteAt) {
					result.WriteString(value[i-quoteAt : i+1])
					value = value[i+1:]
					closed = true
					break
				}
				slashes = 0
			}
			if !closed {
				return result.String()
			}
			continue
		}

		end := strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(",\"'", r) })
		if end < 0 {
			end = len(value)
		}
		result.WriteString(replacement)
		if strings.EqualFold(value[:end], "bearer") || strings.EqualFold(value[:end], "basic") {
			next := skipSpace(value, end)
			if next > end {
				result.WriteString(value[end:next])
				extra := strings.IndexFunc(value[next:], func(r rune) bool {
					return unicode.IsSpace(r) || strings.ContainsRune(",\"'", r)
				})
				if extra < 0 {
					extra = len(value) - next
				}
				end = next + extra
			}
		}
		value = value[end:]
	}
}

func skipSpace(value string, index int) int {
	for index < len(value) {
		r, n := utf8.DecodeRuneInString(value[index:])
		if !unicode.IsSpace(r) || r == '\n' {
			break
		}
		index += n
	}
	return index
}
