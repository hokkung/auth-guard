package guard

import (
	"net/http"
	"slices"
	"strings"
)

type routeMatch int

const (
	matchNone routeMatch = iota
	matchPath
	matchFull
)

type route struct {
	path      string
	prefix    bool
	methods   []string
	flow      FlowType
	protected bool
	hasBody   bool
}

var publicRoutes = []route{
	{path: "/self-service/login/browser", methods: []string{http.MethodGet}, flow: FlowLogin, protected: true},
	{path: "/self-service/login/api", methods: []string{http.MethodGet}, flow: FlowLogin, protected: true},
	{path: "/self-service/login/flows", methods: []string{http.MethodGet}, flow: FlowLogin, protected: true},
	{path: "/self-service/login", methods: []string{http.MethodPost}, flow: FlowLogin, protected: true, hasBody: true},

	{path: "/self-service/registration/browser", methods: []string{http.MethodGet}, flow: FlowRegistration, protected: true},
	{path: "/self-service/registration/api", methods: []string{http.MethodGet}, flow: FlowRegistration, protected: true},
	{path: "/self-service/registration/flows", methods: []string{http.MethodGet}, flow: FlowRegistration, protected: true},
	{path: "/self-service/registration", methods: []string{http.MethodPost}, flow: FlowRegistration, protected: true, hasBody: true},

	{path: "/self-service/recovery/browser", methods: []string{http.MethodGet}, flow: FlowRecovery, protected: true},
	{path: "/self-service/recovery/api", methods: []string{http.MethodGet}, flow: FlowRecovery, protected: true},
	{path: "/self-service/recovery/flows", methods: []string{http.MethodGet}, flow: FlowRecovery, protected: true},
	{path: "/self-service/recovery", methods: []string{http.MethodPost}, flow: FlowRecovery, protected: true, hasBody: true},

	{path: "/self-service/verification/browser", methods: []string{http.MethodGet}, flow: FlowVerification, protected: true},
	{path: "/self-service/verification/api", methods: []string{http.MethodGet}, flow: FlowVerification, protected: true},
	{path: "/self-service/verification/flows", methods: []string{http.MethodGet}, flow: FlowVerification, protected: true},
	{path: "/self-service/verification", methods: []string{http.MethodPost}, flow: FlowVerification, protected: true, hasBody: true},

	{path: "/self-service/settings/browser", methods: []string{http.MethodGet}, flow: FlowSettings, protected: true},
	{path: "/self-service/settings/api", methods: []string{http.MethodGet}, flow: FlowSettings, protected: true},
	{path: "/self-service/settings/flows", methods: []string{http.MethodGet}, flow: FlowSettings, protected: true},
	{path: "/self-service/settings", methods: []string{http.MethodPost}, flow: FlowSettings, protected: true, hasBody: true},

	{path: "/self-service/logout/browser", methods: []string{http.MethodGet}, flow: FlowLogout},
	{path: "/self-service/logout", methods: []string{http.MethodGet, http.MethodPost, http.MethodDelete}, flow: FlowLogout},
	{path: "/self-service/logout/api", methods: []string{http.MethodDelete}, flow: FlowLogout},

	{path: "/sessions/whoami", methods: []string{http.MethodGet}, flow: FlowSession},

	{path: "/schemas/", prefix: true, methods: []string{http.MethodGet}, flow: FlowPublic},
	{path: "/.well-known/ory/webauthn.js", methods: []string{http.MethodGet}, flow: FlowPublic},
}

func lookupRoute(method, path string) (route, routeMatch) {
	clean := normalizePath(path)
	best := -1
	for i := range publicRoutes {
		r := publicRoutes[i]
		if r.prefix {
			if !strings.HasPrefix(clean, r.path) || len(clean) == len(r.path) {
				continue
			}
		} else if clean != r.path {
			continue
		}
		if best < 0 || len(r.path) > len(publicRoutes[best].path) {
			best = i
		}
	}
	if best < 0 {
		return route{}, matchNone
	}
	r := publicRoutes[best]
	if !methodAllowed(r, method) {
		return r, matchPath
	}
	return r, matchFull
}

func methodAllowed(r route, method string) bool {
	if method == http.MethodOptions {
		return true
	}
	return slices.Contains(r.methods, method)
}

func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimRight(p, "/")
		if p == "" {
			return "/"
		}
	}
	return p
}
