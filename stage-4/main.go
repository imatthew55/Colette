package main

import (
	_ "embed"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed dashboard.html
var dashboard []byte

type routeInfo struct {
	operation, role, id string
}

func resolve(method, path string) routeInfo {
	switch method + " " + path {
	case "POST /releases", "POST /advisories", "POST /yanks":
		return routeInfo{path[1:], "feed", ""}
	case "POST /tokens", "POST /plans", "GET /summary":
		return routeInfo{path[1:], "ops", ""}
	case "GET /exposures":
		return routeInfo{"exposures", "reader", ""}
	case "POST /freezes", "POST /acceptances":
		return routeInfo{path[1:], "reader", ""}
	}
	parts := strings.Split(path, "/")
	if len(parts) < 3 || parts[0] != "" {
		return routeInfo{}
	}
	if method == "GET" && len(parts) == 3 {
		switch parts[1] {
		case "deployments":
			return routeInfo{"deployment", "reader", parts[2]}
		case "advisories":
			return routeInfo{"advisory", "ops", parts[2]}
		}
	}
	if method == "POST" && len(parts) == 4 {
		switch parts[1] + "/" + parts[3] {
		case "deployments/scans":
			return routeInfo{"scans", "scanner", parts[2]}
		case "deployments/changes":
			return routeInfo{"changes", "ops", parts[2]}
		case "advisories/exploited", "advisories/amendments", "advisories/withdrawal":
			return routeInfo{parts[3], "feed", parts[2]}
		}
	}
	return routeInfo{}
}

func (fleet *state) hasPath(route routeInfo, caller string) bool {
	switch route.operation {
	case "deployment", "scans", "changes":
		return fleet.deps[route.id].visible(caller)
	case "advisory", "exploited", "amendments", "withdrawal":
		return fleet.advisories[route.id] != nil
	}
	return true
}

type service struct {
	mu      sync.Mutex
	rebuild sync.Mutex
	store   *journal
	fleet   *state
}

func (api *service) replace(path string, data []byte) response {
	api.rebuild.Lock()
	defer api.rebuild.Unlock()
	body, ok := decode(data)
	if !ok {
		return invalid
	}
	var fleet *state
	var logData []byte
	if path == "/_test/reset" {
		fleet, ok = reset(body)
		logData = append(event{Path: path, Body: body}.line(), boundary...)
	} else {
		fleet, logData, ok = restore(body)
	}
	if !ok {
		return invalid
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	api.store.replace(logData)
	api.fleet = fleet
	return response{status: 204}
}

func (api *service) handle(request *http.Request, data []byte) response {
	path := request.URL.Path
	if request.Method == "POST" && (path == "/_test/reset" || path == "/_test/import") {
		return api.replace(path, data)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if request.Method == "GET" && path == "/_test/export" {
		return api.store.export()
	}
	fleet := api.fleet
	scheme, token, _ := strings.Cut(request.Header.Get("Authorization"), " ")
	caller := fleet.tokens[token]
	if !strings.EqualFold(scheme, "Bearer") || caller == "" || len(request.Header.Values("Authorization")) != 1 {
		return failure(401, "unauthenticated")
	}
	route := resolve(request.Method, path)
	if route.role == "" {
		return notFound
	}
	reader := caller == "ops" || strings.HasPrefix(caller, "team/")
	if route.role != caller && !(route.role == "reader" && reader) {
		return failure(403, "forbidden")
	}
	pathExists := fleet.hasPath(route, caller)
	if request.Method == "GET" {
		if !pathExists {
			return notFound
		}
		if len(data) > 0 {
			return invalid
		}
		query, err := url.ParseQuery(request.URL.RawQuery)
		if err != nil {
			return invalid
		}
		if route.operation == "exposures" {
			return fleet.exposures(caller, query)
		}
		if route.operation == "advisory" {
			return fleet.advisoryResponse(200, *fleet.advisories[route.id])
		}
		view, valid := fleet.readTime(query, route.operation == "summary")
		if !valid {
			return invalid
		}
		switch route.operation {
		case "deployment":
			return answer(200, object{"deployment": fleet.deps[route.id].at(view)})
		case "summary":
			return fleet.totals(view)
		}
	}
	key := request.Header.Get("Idempotency-Key")
	body, ok := decode(data)
	if !ok || !validKey(key) || len(request.Header.Values("Idempotency-Key")) != 1 {
		if !pathExists {
			return notFound
		}
		return invalid
	}
	entry := event{Path: path, Key: key, Body: body}
	if route.operation == "freezes" || route.operation == "acceptances" {
		entry.Caller = caller
	}
	cmd, valid := fleet.validate(route.operation, route.id, body)
	if !valid {
		if !pathExists || route.operation == "amendments" && fleet.previouslyMissing(caller, entry) {
			return notFound
		}
		return invalid
	}
	result, line := fleet.execute(caller, entry, cmd, pathExists)
	api.store.append(line)
	return result
}

func (api *service) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method == "GET" && request.URL.Path == "/dashboard" {
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		writer.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
		writer.Write(dashboard)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	if request.Method == "GET" && request.URL.Path == "/health" {
		io.WriteString(writer, `{"ready":true}`)
		return
	}
	data, err := io.ReadAll(request.Body)
	if err != nil {
		data = nil
	}
	result := api.handle(request, data)
	writer.WriteHeader(result.status)
	if result.body != nil {
		writer.Write(result.body)
	}
}

func main() {
	port, path := os.Getenv("PORT"), os.Getenv("EXPOSURE_FILE")
	if port == "" {
		port = "8080"
	}
	if path == "" {
		path = "exposure.journal"
	}
	store, fleet := load(path)
	server := http.Server{Addr: ":" + port, Handler: &service{store: store, fleet: fleet}, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}
