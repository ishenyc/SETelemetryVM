package vm

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type Field struct {
	Name  string
	Value any
}

type OrderedObject []Field

func (o OrderedObject) MarshalJSON() ([]byte, error) {
	var out bytes.Buffer
	out.WriteByte('{')
	for i, field := range o {
		if field.Name == "" {
			return nil, errors.New("ordered_json_empty_key")
		}
		if i > 0 {
			out.WriteByte(',')
		}
		name, _ := json.Marshal(field.Name)
		value, err := json.Marshal(field.Value)
		if err != nil {
			return nil, err
		}
		out.Write(name)
		out.WriteByte(':')
		out.Write(value)
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

type FormPair struct {
	Name  string
	Value string
}

func EncodeURIComponent(value string) string {
	const hex = "0123456789ABCDEF"
	var out strings.Builder
	for _, b := range []byte(value) {
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.ContainsRune("-_.!~*'()", rune(b)) {
			out.WriteByte(b)
			continue
		}
		out.WriteByte('%')
		out.WriteByte(hex[b>>4])
		out.WriteByte(hex[b&15])
	}
	return out.String()
}

func DecodeURIComponent(value string) (string, error) {
	var out bytes.Buffer
	for i := 0; i < len(value); i++ {
		if value[i] != '%' {
			out.WriteByte(value[i])
			continue
		}
		if i+2 >= len(value) {
			return "", errors.New("percent_escape_truncated")
		}
		v, err := strconv.ParseUint(value[i+1:i+3], 16, 8)
		if err != nil {
			return "", errors.New("percent_escape_invalid")
		}
		out.WriteByte(byte(v))
		i += 2
	}
	return out.String(), nil
}

func EncodeForm(pairs []FormPair) []byte {
	encoded := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		value := strings.ReplaceAll(EncodeURIComponent(pair.Value), "%20", "+")
		encoded = append(encoded, pair.Name+"="+value)
	}
	return []byte(strings.Join(encoded, "&"))
}

func EncodeNestedForm(fields map[string]any) []byte {
	pairs := []FormPair{}
	keys := jsOwnKeys(fields)
	for _, key := range keys {
		appendNestedPair(&pairs, key, fields[key], 0)
	}
	return EncodeForm(pairs)
}

func appendNestedPair(pairs *[]FormPair, prefix string, value any, depth int) {
	if depth > 32 {
		return
	}
	switch value := value.(type) {
	case map[string]any:
		for _, key := range jsOwnKeys(value) {
			appendNestedPair(pairs, prefix+"["+key+"]", value[key], depth+1)
		}
	case []any:
		for index, item := range value {
			appendNestedPair(pairs, prefix+"["+strconv.Itoa(index)+"]", item, depth+1)
		}
	case []string:
		for index, item := range value {
			appendNestedPair(pairs, prefix+"["+strconv.Itoa(index)+"]", item, depth+1)
		}
	default:
		text, _ := scalarString(value)
		*pairs = append(*pairs, FormPair{Name: prefix, Value: text})
	}
}

func jsOwnKeys(fields map[string]any) []string {
	indices := []int{}
	names := []string{}
	byIndex := map[int]string{}
	for key := range fields {
		index, err := strconv.Atoi(key)
		if err == nil && index >= 0 && strconv.Itoa(index) == key {
			indices = append(indices, index)
			byIndex[index] = key
		} else {
			names = append(names, key)
		}
	}
	sort.Ints(indices)
	sort.Strings(names)
	result := make([]string, 0, len(fields))
	for _, index := range indices {
		result = append(result, byIndex[index])
	}
	return append(result, names...)
}

func DecodeForm(body []byte) ([]FormPair, error) {
	if len(body) == 0 {
		return nil, nil
	}
	parts := strings.Split(string(body), "&")
	pairs := make([]FormPair, 0, len(parts))
	for _, part := range parts {
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			return nil, errors.New("form_pair_invalid")
		}
		decoded, err := DecodeURIComponent(strings.ReplaceAll(value, "+", "%20"))
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, FormPair{Name: name, Value: decoded})
	}
	return pairs, nil
}

func CompactJSON(value any) ([]byte, error) {
	return json.Marshal(value)
}

func EncodeSingle(event OrderedObject) ([]byte, error) {
	pairs := make([]FormPair, 0, len(event))
	for _, field := range event {
		value, err := scalarString(field.Value)
		if err != nil {
			return nil, fmt.Errorf("single field %s: %w", field.Name, err)
		}
		pairs = append(pairs, FormPair{Name: field.Name, Value: value})
	}
	return EncodeForm(pairs), nil
}

func EncodeBatch(clientID string, events []OrderedObject) ([]byte, error) {
	encoded, err := json.Marshal(events)
	if err != nil {
		return nil, err
	}
	return EncodeForm([]FormPair{
		{Name: "client_id", Value: clientID},
		{Name: "num_requests", Value: strconv.Itoa(len(events))},
		{Name: "events", Value: string(encoded)},
	}), nil
}

func EncodeDevice(document OrderedObject) ([]byte, error) {
	encoded, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	percent := EncodeURIComponent(string(encoded))
	return []byte(base64.StdEncoding.EncodeToString([]byte(percent))), nil
}

func DecodeDevice(body []byte) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(string(body))
	if err != nil {
		return nil, err
	}
	value, err := DecodeURIComponent(string(decoded))
	if err != nil {
		return nil, err
	}
	return []byte(value), nil
}

func scalarString(value any) (string, error) {
	switch value := value.(type) {
	case string:
		return value, nil
	case bool:
		if value {
			return "true", nil
		}
		return "false", nil
	case int:
		return strconv.Itoa(value), nil
	case int64:
		return strconv.FormatInt(value, 10), nil
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64), nil
	case nil:
		return "", nil
	default:
		encoded, err := json.Marshal(value)
		return string(encoded), err
	}
}
