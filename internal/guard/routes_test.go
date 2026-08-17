package guard

import (
	"net/http"
	"testing"
)

func TestLookupRoute(t *testing.T) {
	cases := []struct {
		method    string
		path      string
		want      routeMatch
		flow      FlowType
		protected bool
	}{
		{http.MethodPost, "/self-service/login", matchFull, FlowLogin, true},
		{http.MethodGet, "/self-service/login/browser", matchFull, FlowLogin, true},
		{http.MethodGet, "/self-service/login/flows?id=x", matchNone, FlowNone, false},
		{http.MethodGet, "/self-service/login", matchPath, FlowLogin, true},
		{http.MethodGet, "/sessions/whoami", matchFull, FlowSession, false},
		{http.MethodGet, "/schemas/default", matchFull, FlowPublic, false},
		{http.MethodGet, "/schemas/", matchNone, FlowNone, false},
		{http.MethodGet, "/admin/identities", matchNone, FlowNone, false},
		{http.MethodPost, "/admin/identities", matchNone, FlowNone, false},
		{http.MethodGet, "/identities", matchNone, FlowNone, false},
		{http.MethodGet, "/metrics/prometheus", matchNone, FlowNone, false},
		{http.MethodGet, "/health/ready", matchNone, FlowNone, false},
		{http.MethodGet, "/courier/messages", matchNone, FlowNone, false},
		{http.MethodGet, "//self-service//login//browser", matchFull, FlowLogin, true},
		{http.MethodGet, "/self-service/login/browser/", matchFull, FlowLogin, true},
		{http.MethodOptions, "/self-service/login", matchFull, FlowLogin, true},
	}
	for _, tc := range cases {
		rt, m := lookupRoute(tc.method, tc.path)
		if m != tc.want {
			t.Errorf("%s %s: match = %v, want %v", tc.method, tc.path, m, tc.want)
			continue
		}
		if m == matchNone {
			continue
		}
		if rt.flow != tc.flow || rt.protected != tc.protected {
			t.Errorf("%s %s: flow=%q protected=%v, want %q/%v", tc.method, tc.path, rt.flow, rt.protected, tc.flow, tc.protected)
		}
	}
}

func TestLookupRoutePrefersLongestMatch(t *testing.T) {
	rt, m := lookupRoute(http.MethodGet, "/self-service/logout/browser")
	if m != matchFull || rt.path != "/self-service/logout/browser" {
		t.Fatalf("got path %q match %v", rt.path, m)
	}
}
