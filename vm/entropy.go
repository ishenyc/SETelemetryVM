package vm

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
)

type Entropy struct {
	key     []byte
	domain  string
	counter uint64
}

func (e *Entropy) Decimal(minimum, maximum float64, precision int) float64 {
	if maximum <= minimum {
		return minimum
	}
	raw := float64(binary.BigEndian.Uint64(e.Bytes(8))>>11) / float64(uint64(1)<<53)
	value := minimum + raw*(maximum-minimum)
	if precision < 0 {
		return value
	}
	power := math.Pow10(precision)
	return math.Round(value*power) / power
}

func NewEntropy(key []byte, domain string) (*Entropy, error) {
	if len(key) < 16 || domain == "" {
		return nil, errors.New("entropy_configuration_invalid")
	}
	copyKey := append([]byte(nil), key...)
	return &Entropy{key: copyKey, domain: domain}, nil
}

func (e *Entropy) Bytes(n int) []byte {
	if n <= 0 {
		return nil
	}
	out := make([]byte, 0, n)
	for len(out) < n {
		e.counter++
		counter := make([]byte, 8)
		binary.BigEndian.PutUint64(counter, e.counter)
		mac := hmac.New(sha256.New, e.key)
		mac.Write([]byte(e.domain))
		mac.Write([]byte{0})
		mac.Write(counter)
		out = append(out, mac.Sum(nil)...)
	}
	return out[:n]
}

func (e *Entropy) Intn(max int) int {
	if max <= 0 {
		return 0
	}
	v := binary.BigEndian.Uint64(e.Bytes(8))
	return int(v % uint64(max))
}

func (e *Entropy) UUID() string {
	b := e.Bytes(16)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func DeriveKey(seed []byte, labels ...string) []byte {
	mac := hmac.New(sha256.New, seed)
	for i, label := range labels {
		if i > 0 {
			mac.Write([]byte{0})
		}
		mac.Write([]byte(label))
	}
	return mac.Sum(nil)
}
