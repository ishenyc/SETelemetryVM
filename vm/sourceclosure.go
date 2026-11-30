package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"sort"
	"strings"
)

type SourceFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type SourceClosure struct {
	Schema string       `json:"schema"`
	Files  []SourceFile `json:"files"`
	Digest string       `json:"digest"`
}

// BuildSourceClosure hashes a caller-selected source filesystem. Generated
// outputs, private captures and VCS metadata are deliberately excluded.
func BuildSourceClosure(source fs.FS) (SourceClosure, error) {
	paths := []string{}
	err := fs.WalkDir(source, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path == ".git" || strings.HasPrefix(path, ".git/") {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") || strings.Contains(path, "resources/") {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return SourceClosure{}, err
	}
	if len(paths) == 0 {
		return SourceClosure{}, errors.New("source_closure_empty")
	}
	sort.Strings(paths)
	closure := SourceClosure{Schema: "se-telemetry-source-closure.v1"}
	material := []byte{}
	for _, path := range paths {
		bytes, readErr := fs.ReadFile(source, path)
		if readErr != nil {
			return SourceClosure{}, readErr
		}
		digest := sha256.Sum256(bytes)
		hexDigest := hex.EncodeToString(digest[:])
		closure.Files = append(closure.Files, SourceFile{Path: path, SHA256: hexDigest})
		material = append(material, []byte(path)...)
		material = append(material, 0)
		material = append(material, []byte(hexDigest)...)
		material = append(material, '\n')
	}
	digest := sha256.Sum256(material)
	closure.Digest = hex.EncodeToString(digest[:])
	return closure, nil
}
