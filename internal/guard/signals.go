package guard

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	DefaultClientIPHeader = "Cf-Connecting-Ip"
	DefaultBotScoreHeader = "Cf-Bot-Management-Score"
)

var strippedRequestHeaders = []string{
	"Forwarded",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Port",
	"X-Real-Ip",
	"X-Guard-Decision",
	"X-Guard-Reason",
	"X-Guard-Score",
	"X-Guard-Identifier-Key",
	"X-Guard-Captcha",
	"X-Guard-Pass",
}

func (p *Proxy) collectSignals(r *http.Request, rt route) (Signals, error) {
	s := Signals{
		FlowType: rt.flow,
		Method:   r.Method,
		Path:     r.URL.Path,
		IP:       p.clientIP(r),
		DeviceID: truncate(r.Header.Get("X-Device-Id"), 128),
	}
	s.BotScore, s.BotScored = p.botScore(r)
	if !rt.hasBody {
		return s, nil
	}
	raw, err := p.readIdentifier(r)
	if err != nil {
		return s, err
	}
	s.Identifier = normalizeIdentifier(raw)
	s.IdentifierKey = p.identifierKey(s.Identifier)
	return s, nil
}

func (p *Proxy) clientIP(r *http.Request) netip.Addr {
	peer := remoteAddr(r)
	if !peer.IsValid() || !p.isTrustedProxy(peer) {
		return peer
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(p.clientIPHeader))); err == nil {
		return ip.Unmap()
	}
	return peer
}

func (p *Proxy) botScore(r *http.Request) (int, bool) {
	if p.botScoreHeader == "" || !p.isTrustedProxy(remoteAddr(r)) {
		return 0, false
	}
	raw := strings.TrimSpace(r.Header.Get(p.botScoreHeader))
	if raw == "" {
		return 0, false
	}
	score, err := strconv.Atoi(raw)
	if err != nil || score < 1 || score > 99 {
		return 0, false
	}
	return score, true
}

func (p *Proxy) ipKey(ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return ""
	}
	if ip.Is4() {
		return ip.String()
	}
	pfx, err := ip.Prefix(p.ipv6KeyBits)
	if err != nil {
		return ip.String()
	}
	return pfx.String()
}

func (p *Proxy) isTrustedProxy(ip netip.Addr) bool {
	unmapped := ip.Unmap()
	for _, pfx := range p.trustedProxies {
		if pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

func remoteAddr(r *http.Request) netip.Addr {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	if ip, err := netip.ParseAddr(r.RemoteAddr); err == nil {
		return ip.Unmap()
	}
	return netip.Addr{}
}

type bodyReadCloser struct {
	io.Reader
	io.Closer
}

func (p *Proxy) readIdentifier(r *http.Request) (string, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return "", nil
	}
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch mt {
	case "application/json", "application/x-www-form-urlencoded":
	default:
		return "", nil
	}

	buf, err := io.ReadAll(io.LimitReader(r.Body, p.maxBodyBytes+1))
	if err != nil {
		r.Body = bodyReadCloser{Reader: io.MultiReader(bytes.NewReader(buf), r.Body), Closer: r.Body}
		return "", err
	}
	if int64(len(buf)) > p.maxBodyBytes {
		r.Body = bodyReadCloser{Reader: io.MultiReader(bytes.NewReader(buf), r.Body), Closer: r.Body}
		return "", nil
	}
	r.Body = bodyReadCloser{Reader: bytes.NewReader(buf), Closer: r.Body}
	r.ContentLength = int64(len(buf))
	return parseIdentifier(mt, buf), nil
}

func parseIdentifier(mediaType string, body []byte) string {
	if mediaType == "application/json" {
		var payload struct {
			Identifier string `json:"identifier"`
			Email      string `json:"email"`
			Traits     struct {
				Email string `json:"email"`
				Phone string `json:"phone"`
			} `json:"traits"`
		}
		if json.Unmarshal(body, &payload) == nil {
			return firstNonEmpty(payload.Identifier, payload.Email, payload.Traits.Email, payload.Traits.Phone)
		}
		return ""
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return ""
	}
	return firstNonEmpty(
		vals.Get("identifier"),
		vals.Get("email"),
		vals.Get("traits.email"),
		vals.Get("traits.phone"),
	)
}

func (p *Proxy) identifierKey(identifier string) string {
	if identifier == "" {
		return ""
	}
	mac := hmac.New(sha256.New, p.identifierPepper)
	mac.Write([]byte(identifier))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func normalizeIdentifier(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	return truncate(id, 320)
}

func truncate(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

func clamp01(f float64) float64 {
	switch {
	case f < 0 || f != f:
		return 0
	case f > 1:
		return 1
	default:
		return f
	}
}
