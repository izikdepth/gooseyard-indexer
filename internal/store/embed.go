package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"math"
	"net/http"
	"strings"
	"time"
	"unicode"
)

const embedDims = 192

// Embedder turns text into an L2-normalized dense vector for hybrid semantic search.
type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
}

// HashEmbedder computes zero-dependency semantic vectors from identifier-split tokens + character trigrams.
type HashEmbedder struct{}

func (HashEmbedder) Embed(_ context.Context, text string) ([]float32, error) {
	vec := make([]float32, embedDims)
	tokens := tokenizeSemantic(text)
	if len(tokens) == 0 {
		return vec, nil
	}
	for _, tok := range tokens {
		addHashedFeature(vec, "w:"+tok, 1.0)
		if len(tok) >= 4 {
			for i := 0; i <= len(tok)-3; i++ {
				addHashedFeature(vec, "c:"+tok[i:i+3], 0.35)
			}
		}
	}
	normalizeVec(vec)
	return vec, nil
}

// HTTPEmbedder queries an external Ollama (/api/embeddings) or OpenAI-compatible (/v1/embeddings) endpoint,
// falling back to HashEmbedder if unreachable.
type HTTPEmbedder struct {
	Endpoint string
	Model    string
	Client   *http.Client
	Fallback HashEmbedder
}

func (h *HTTPEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	if h.Endpoint == "" || h.Model == "" {
		return h.Fallback.Embed(ctx, text)
	}
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	payload, _ := json.Marshal(map[string]any{
		"model":  h.Model,
		"prompt": text,
		"input":  text,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return h.Fallback.Embed(ctx, text)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return h.Fallback.Embed(ctx, text)
	}
	defer func() { _ = resp.Body.Close() }()

	var out struct {
		Embedding []float32 `json:"embedding"`
		Data      []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return h.Fallback.Embed(ctx, text)
	}
	vec := out.Embedding
	if len(vec) == 0 && len(out.Data) > 0 {
		vec = out.Data[0].Embedding
	}
	if len(vec) == 0 {
		return h.Fallback.Embed(ctx, text)
	}
	normalizeVec(vec)
	return vec, nil
}

func tokenizeSemantic(text string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) >= 2 {
			out = append(out, strings.ToLower(string(cur)))
		}
		cur = cur[:0]
	}
	for _, r := range text {
		switch {
		case unicode.IsUpper(r):
			if len(cur) > 0 && unicode.IsLower(cur[len(cur)-1]) {
				flush()
			}
			cur = append(cur, unicode.ToLower(r))
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	return out
}

func addHashedFeature(vec []float32, feat string, weight float32) {
	h := fnv.New64a()
	_, _ = h.Write([]byte(feat))
	v := h.Sum64()
	idx := int(v % uint64(len(vec)))
	if (v>>63)&1 == 1 {
		vec[idx] -= weight
	} else {
		vec[idx] += weight
	}
}

func normalizeVec(v []float32) {
	var sum float64
	for _, x := range v {
		sum += float64(x) * float64(x)
	}
	if sum == 0 {
		return
	}
	inv := float32(1.0 / math.Sqrt(sum))
	for i := range v {
		v[i] *= inv
	}
}

func encodeVec(v []float32) []byte {
	if len(v) == 0 {
		return nil
	}
	buf := make([]byte, len(v)*4)
	for i, x := range v {
		binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(x))
	}
	return buf
}

func decodeVec(b []byte) []float32 {
	if len(b) == 0 || len(b)%4 != 0 {
		return nil
	}
	v := make([]float32, len(b)/4)
	for i := range v {
		v[i] = math.Float32frombits(binary.LittleEndian.Uint32(b[i*4:]))
	}
	return v
}

func cosineSim(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
	}
	return dot
}
