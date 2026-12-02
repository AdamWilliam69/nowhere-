package ports

import (
	"net"
	"strings"
)

type ufwRule struct {
	target string
	proto  string
}

// parseUFWAdded reads globally scoped, inbound allow/limit rules from ufw show added.
// Rules scoped to an interface, destination, source, or source port do not cover
// a managed listener on all addresses.
func parseUFWAdded(output string) []ufwRule {
	var rules []ufwRule
	for line := range strings.SplitSeq(output, "\n") {
		fields := ufwWords(line)
		if len(fields) < 3 || fields[0] != "ufw" || (fields[1] != "allow" && fields[1] != "limit") {
			continue
		}
		fields = fields[2:]
		if fields[0] == "in" {
			fields = fields[1:]
		}
		if len(fields) > 0 && (fields[0] == "log" || fields[0] == "log-all") {
			fields = fields[1:]
		}
		if len(fields) == 0 || fields[0] == "on" || fields[0] == "out" {
			continue
		}
		if len(fields) == 1 {
			target, proto, _ := strings.Cut(fields[0], "/")
			rules = append(rules, ufwRule{target, proto})
			continue
		}
		if fields[0] == "from" {
			if fields[1] != "any" {
				continue
			}
			fields = fields[2:]
		}
		if len(fields) < 4 || fields[0] != "to" || fields[1] != "any" || fields[2] != "port" {
			continue
		}
		rule := ufwRule{target: fields[3]}
		switch {
		case len(fields) == 4:
			rules = append(rules, rule)
		case len(fields) == 6 && fields[4] == "proto":
			rule.proto = fields[5]
			rules = append(rules, rule)
		}
	}
	return rules
}

func ufwWords(line string) []string {
	var words []string
	var word strings.Builder
	var quote rune
	escaped, quoted := false, false
	for _, c := range line {
		switch {
		case escaped:
			word.WriteRune(c)
			escaped = false
		case c == '\\' && quote != '\'':
			escaped = true
			quoted = true
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				word.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote = c
			quoted = true
		case c == ' ' || c == '\t':
			if word.Len() > 0 {
				// UFW prints the comment verbatim inside single quotes.
				// Its punctuation does not belong to the rule's syntax.
				if !quoted && len(words) >= 3 && word.String() == "comment" {
					return words
				}
				words = append(words, word.String())
				word.Reset()
			}
			quoted = false
		default:
			word.WriteRune(c)
		}
	}
	if quote != 0 || escaped {
		return nil
	}
	if word.Len() > 0 {
		words = append(words, word.String())
	}
	return words
}

func (r ufwRule) allows(port int, proto string) bool {
	if r.proto != "" && r.proto != proto {
		return false
	}
	for target := range strings.SplitSeq(strings.ToLower(r.target), ",") {
		first, last, span := strings.Cut(target, ":")
		if span {
			if lo, hi := portNumber(first), portNumber(last); lo != 0 && lo <= port && port <= hi {
				return true
			}
			continue
		}
		if portNumber(target) == port {
			return true
		}
		switch target {
		case "openssh":
			if proto == "tcp" && port == 22 {
				return true
			}
		case "nginx full", "nginx http", "nginx https":
			if proto == "tcp" && ((target != "nginx http" && port == 443) ||
				(target != "nginx https" && port == 80)) {
				return true
			}
		default:
			if n, err := net.LookupPort(proto, target); err == nil && n == port {
				return true
			}
		}
	}
	return false
}
