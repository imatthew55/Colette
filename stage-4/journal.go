package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

type retryKey struct{ caller, key string }
type receipt struct {
	digest [32]byte
	result response
}

type event struct {
	Path   string `json:"path"`
	Key    string `json:"key"`
	Body   object `json:"body"`
	Caller string `json:"caller,omitempty"`
}

func (entry event) line() []byte {
	encoded, err := json.Marshal(entry)
	if err != nil {
		panic(err)
	}
	return append(encoded, '\n')
}

func validKey(key string) bool {
	return key != "" && utf8.ValidString(key) && utf8.RuneCountInString(key) <= 200
}

func (fleet *state) previouslyMissing(caller string, entry event) bool {
	saved := fleet.retries[retryKey{caller, entry.Key}]
	return saved.result.status == 404 && saved.digest == sha256.Sum256(entry.line())
}

func (fleet *state) execute(caller string, entry event, cmd *command, pathExists bool) (response, []byte) {
	line := entry.line()
	key := retryKey{caller, entry.Key}
	digest := sha256.Sum256(line)
	if saved, exists := fleet.retries[key]; exists {
		if !pathExists {
			return notFound, nil
		}
		if saved.digest != digest {
			return failure(409, "idempotency_key_reuse"), nil
		}
		return saved.result, nil
	}
	result := notFound
	if pathExists {
		result = fleet.mutate(cmd, caller)
	}
	if result.status == 200 || result.status == 201 {
		if fleet.today.before(cmd.date) {
			fleet.today = cmd.date
		}
		clear(fleet.summaries)
	}
	fleet.retries[key] = receipt{digest, result}
	return result, line
}

func replay(data []byte) (*state, bool) {
	fleet := newState()
	if len(data) == 0 {
		return fleet, true
	}
	first := true
	for len(data) > 0 {
		index := bytes.IndexByte(data, '\n')
		if index < 0 {
			return nil, false
		}
		line := data[:index+1]
		data = data[index+1:]
		if next := generationMarker(line); next != 0 {
			if first || next <= fleet.generation {
				return nil, false
			}
			if fleet.generation == 1 {
				for _, dep := range fleet.deps {
					for _, scan := range dep.scans {
						for index := range scan.packages {
							scan.packages[index].Ecosystem = "plain"
						}
					}
				}
			} else if fleet.generation == 2 {
				fleet.floor = fleet.today
			} else if fleet.generation == 3 {
				fleet.knownFloor = fleet.today
			}
			fleet.generation = next
			continue
		}
		var entry event
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.UseNumber()
		if decoder.Decode(&entry) != nil {
			return nil, false
		}
		if first {
			var ok bool
			fleet, ok = reset(entry.Body)
			if !ok || entry.Path != "/_test/reset" || entry.Key != "" || entry.Caller != "" || !bytes.Equal(line, entry.line()) {
				return nil, false
			}
			fleet.generation = 1
			first = false
			continue
		}
		route := resolve("POST", entry.Path)
		if route.role == "" || !validKey(entry.Key) {
			return nil, false
		}
		caller := route.role
		if route.operation == "freezes" || route.operation == "acceptances" {
			caller = entry.Caller
			if fleet.callers[caller] == "" || (caller != "ops" && !strings.HasPrefix(caller, "team/")) {
				return nil, false
			}
		} else if entry.Caller != "" {
			return nil, false
		}
		cmd, ok := fleet.validate(route.operation, route.id, entry.Body)
		if !ok {
			return nil, false
		}
		_, canonical := fleet.execute(caller, entry, cmd, fleet.hasPath(route, caller))
		if !bytes.Equal(line, canonical) {
			return nil, false
		}
	}
	return fleet, fleet.generation == 4
}

type journal struct {
	path     string
	file     *os.File
	exported response
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func load(path string) (*journal, *state) {
	must(os.MkdirAll(filepath.Dir(path), 0700))
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	must(err)
	data, err := io.ReadAll(file)
	must(err)
	if end := bytes.LastIndexByte(data, '\n') + 1; end != len(data) {
		must(file.Truncate(int64(end)))
		must(file.Sync())
		data = data[:end]
	}
	fleet, ok := replay(data)
	if !ok {
		log.Fatal("invalid journal")
	}
	return &journal{path: path, file: file}, fleet
}

func (store *journal) append(line []byte) {
	if len(line) == 0 {
		return
	}
	_, err := store.file.Write(line)
	must(err)
	must(store.file.Sync())
	store.exported = response{}
}

func (store *journal) replace(data []byte) {
	temp, err := os.OpenFile(store.path+".new", os.O_CREATE|os.O_TRUNC|os.O_RDWR|os.O_APPEND, 0600)
	must(err)
	_, err = temp.Write(data)
	must(err)
	must(temp.Sync())
	must(os.Rename(temp.Name(), store.path))
	directory, err := os.Open(filepath.Dir(store.path))
	must(err)
	must(directory.Sync())
	must(directory.Close())
	must(store.file.Close())
	store.file = temp
	store.exported = response{}
}

const previousBoundary = "exposure-2\n"
const stageThreeBoundary = "exposure-3\n"
const format = "exposure-4"
const boundary = format + "\n"

func generationMarker(line []byte) int {
	switch string(line) {
	case previousBoundary:
		return 2
	case stageThreeBoundary:
		return 3
	case boundary:
		return 4
	}
	return 0
}

func (store *journal) export() response {
	if store.exported.status != 0 {
		return store.exported
	}
	file, err := os.Open(store.path)
	must(err)
	defer file.Close()
	var compressed bytes.Buffer
	writer, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	must(err)
	_, err = io.Copy(writer, file)
	must(err)
	must(writer.Close())
	digest := sha256.Sum256(compressed.Bytes())
	store.exported = answer(200, object{"format": format, "data": compressed.Bytes(), "sha256": hex.EncodeToString(digest[:])})
	return store.exported
}

func restore(body object) (*state, []byte, bool) {
	source := text(body["format"])
	if !fields(body, "format", "data", "sha256") || (source != "exposure-1" && source != "exposure-2" && source != "exposure-3" && source != format) {
		return nil, nil, false
	}
	encoded := text(body["data"])
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(compressed) != encoded {
		return nil, nil, false
	}
	digest := sha256.Sum256(compressed)
	if hex.EncodeToString(digest[:]) != text(body["sha256"]) {
		return nil, nil, false
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, nil, false
	}
	defer reader.Close()
	const maxJournal = 768 << 20
	data, err := io.ReadAll(io.LimitReader(reader, maxJournal+1))
	if err != nil || len(data) > maxJournal {
		return nil, nil, false
	}
	if source != format && len(data) != 0 {
		from := "exposure-1"
		if bytes.Contains(data, []byte("\n"+stageThreeBoundary)) {
			from = "exposure-3"
		} else if bytes.Contains(data, []byte("\n"+previousBoundary)) {
			from = "exposure-2"
		}
		if source != from {
			return nil, nil, false
		}
		data = append(data, boundary...)
	}
	fleet, ok := replay(data)
	return fleet, data, ok
}
