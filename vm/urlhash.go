package vm

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const urlHashSalt = "7766e861-8279-424d-87a1-07a6022fd8cd"

var checkoutAuthorities = map[string]bool{"checkout.stripe.com": true, "qa-checkout.stripe.com": true, "edge-checkout.stripe.com": true}

func HashURL(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" {
		return "", errors.New("document_url_invalid")
	}
	authority := ""
	if parsed.Host != "" {
		authority = "//" + parsed.Host
	}
	remaining := 40
	if authority != "" && !checkoutAuthorities[parsed.Hostname()] {
		var used int
		authority, used = splitAndHash(authority, regexp.MustCompile(`[/\.:]+`), 40, 40)
		remaining -= used
	}
	path, used := splitAndHash(parsed.EscapedPath(), regexp.MustCompile(`[/#?!&+,=]+`), 10, minInt(30, maxInt(1, remaining)))
	remaining -= used
	query := ""
	if parsed.RawQuery != "" {
		query, used = splitAndHash("?"+parsed.RawQuery, regexp.MustCompile(`[/#?!&+,=]+`), 10, maxInt(1, remaining))
		remaining -= used
	}
	fragment := ""
	if parsed.Fragment != "" {
		fragment, _ = splitAndHash("#"+parsed.Fragment, regexp.MustCompile(`[/#?!&+,=]+`), 10, maxInt(1, remaining))
	}
	return parsed.Scheme + ":" + authority + path + query + fragment, nil
}

func HashTitle(value string) string { return saltedHash(value) }

func HashTimestamp(randomHex string, milliseconds int64) (string, error) {
	if !regexp.MustCompile(`^[a-f0-9]{20}$`).MatchString(randomHex) || milliseconds < 1 {
		return "", errors.New("hash_timestamp_input_invalid")
	}
	digest := sha256.Sum256([]byte(randomHex + strconv.FormatInt(milliseconds+1, 10)))
	return strconv.FormatInt(milliseconds, 10) + ":" + strings.ToLower(hexString(digest[:])), nil
}

func splitAndHash(value string, separator *regexp.Regexp, fullHashLimit, totalHashLimit int) (string, int) {
	if value == "" {
		return "", 0
	}
	separators := separator.FindAllStringIndex(value, -1)
	tokens := [][2]int{}
	cursor := 0
	for _, bounds := range separators {
		if bounds[0] > cursor {
			tokens = append(tokens, [2]int{cursor, bounds[0]})
		}
		cursor = bounds[1]
	}
	if cursor < len(value) {
		tokens = append(tokens, [2]int{cursor, len(value)})
	}
	if len(tokens) == 0 {
		return value, 0
	}
	var out strings.Builder
	cursor = 0
	hashed := 0
	for _, token := range tokens {
		if hashed >= totalHashLimit {
			break
		}
		out.WriteString(value[cursor:token[0]])
		last := hashed == totalHashLimit-1
		subjectEnd := token[1]
		if last {
			subjectEnd = len(value)
		}
		replacement := saltedHash(value[token[0]:subjectEnd])
		if !last && hashed >= fullHashLimit {
			replacement = replacement[:6]
		}
		out.WriteString(replacement)
		cursor = subjectEnd
		hashed++
		if last {
			break
		}
	}
	out.WriteString(value[cursor:])
	return out.String(), hashed
}

func saltedHash(value string) string {
	digest := sha256.Sum256([]byte(value + urlHashSalt))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func hexString(value []byte) string {
	const alphabet = "0123456789abcdef"
	out := make([]byte, len(value)*2)
	for index, b := range value {
		out[index*2] = alphabet[b>>4]
		out[index*2+1] = alphabet[b&15]
	}
	return string(out)
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}
