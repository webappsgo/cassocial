package handler

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"mime"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/cassocial/src/server"
)

const (
	submitReplayRetention = 5 * time.Second
	submitReplayMaxItems  = 10000
	submitReplayMaxBody   = 8 << 20
	submitReplayMaxCache  = 64 << 20
	submitReplayMaxForm   = 2 << 20
)

type submissionReplayStore struct {
	mu           sync.Mutex
	entries      map[string]*submissionReplayEntry
	storedBytes  int64
	reservedSize int64
}

type submissionReplayEntry struct {
	key      string
	expires  time.Time
	ready    chan struct{}
	status   int
	header   http.Header
	body     []byte
	reserved int64
}

type submissionResponseWriter struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	tooLarge bool
}

func newSubmissionReplayStore() *submissionReplayStore {
	return &submissionReplayStore{entries: make(map[string]*submissionReplayEntry)}
}

func (store *submissionReplayStore) Middleware(next http.Handler, isFormRoute func(*http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if store == nil || r.Method != http.MethodPost || (isFormRoute != nil && !isFormRoute(r)) {
			next.ServeHTTP(w, r)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || (mediaType != "application/x-www-form-urlencoded" && mediaType != "multipart/form-data") {
			next.ServeHTTP(w, r)
			return
		}
		if mediaType == "multipart/form-data" {
			if err := r.ParseMultipartForm(64 << 10); err != nil {
				http.Error(w, "invalid form submission", http.StatusBadRequest)
				return
			}
			defer func() {
				if r.MultipartForm != nil {
					_ = r.MultipartForm.RemoveAll()
				}
			}()
		} else if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form submission", http.StatusBadRequest)
			return
		}

		fingerprint, err := submitRequestFingerprint(r)
		if err != nil {
			http.Error(w, "invalid form submission", http.StatusBadRequest)
			return
		}
		key := submissionReplayKey(r, fingerprint)
		entry, first, err := store.begin(key, time.Now().UTC())
		if err != nil {
			http.Error(w, "submission in-flight capacity reached", http.StatusServiceUnavailable)
			return
		}
		if !first {
			select {
			case <-entry.ready:
				writeSubmissionResponse(w, entry.status, entry.header, entry.body)
			case <-r.Context().Done():
			}
			return
		}

		capture := &submissionResponseWriter{header: make(http.Header)}
		defer func() {
			if recovered := recover(); recovered != nil {
				store.finish(entry, http.StatusInternalServerError, make(http.Header), []byte("internal server error\n"), time.Now().UTC())
				panic(recovered)
			}
			status := capture.status
			if status == 0 {
				status = http.StatusOK
			}
			body := append([]byte(nil), capture.body.Bytes()...)
			header := capture.header.Clone()
			if capture.tooLarge {
				status = http.StatusInternalServerError
				header = http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}}
				body = []byte("submission response exceeded replay limit\n")
			}
			store.finish(entry, status, header, body, time.Now().UTC())
			writeSubmissionResponse(w, status, header, body)
		}()
		next.ServeHTTP(capture, r)
	})
}

func submissionReplayKey(r *http.Request, fingerprint [32]byte) string {
	hashValue := sha256.New()
	writeFingerprintPart(hashValue, submissionIdentity(r))
	writeFingerprintPart(hashValue, r.Method)
	writeFingerprintPart(hashValue, r.URL.Path)
	writeFingerprintPart(hashValue, hex.EncodeToString(fingerprint[:]))
	return hex.EncodeToString(hashValue.Sum(nil))
}

func submissionIdentity(r *http.Request) string {
	var cookies []string
	for _, name := range []string{"admin_session", "user_session", "setup_session", "owner_token"} {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			digest := sha256.Sum256([]byte(cookie.Value))
			cookies = append(cookies, name+":"+hex.EncodeToString(digest[:]))
		}
	}
	if len(cookies) != 0 {
		sort.Strings(cookies)
		return strings.Join(cookies, "\x00")
	}
	return "client:" + server.ClientIP(r)
}

func (store *submissionReplayStore) begin(key string, now time.Time) (*submissionReplayEntry, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	for item, entry := range store.entries {
		select {
		case <-entry.ready:
			if !now.Before(entry.expires) {
				store.storedBytes -= int64(len(entry.body))
				delete(store.entries, item)
			}
		default:
		}
	}
	if entry, exists := store.entries[key]; exists {
		return entry, false, nil
	}
	if len(store.entries) >= submitReplayMaxItems || store.storedBytes+store.reservedSize+submitReplayMaxBody > submitReplayMaxCache {
		return nil, false, errors.New("submission replay store is full")
	}
	entry := &submissionReplayEntry{key: key, ready: make(chan struct{}), reserved: submitReplayMaxBody}
	store.reservedSize += entry.reserved
	store.entries[key] = entry
	return entry, true, nil
}

func (store *submissionReplayStore) finish(entry *submissionReplayEntry, status int, header http.Header, body []byte, completed time.Time) {
	store.mu.Lock()
	store.reservedSize -= entry.reserved
	entry.reserved = 0
	if store.storedBytes+int64(len(body)) > submitReplayMaxCache {
		status = http.StatusServiceUnavailable
		header = http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}}
		body = []byte("submission replay capacity reached\n")
	}
	entry.status = status
	entry.header = header.Clone()
	entry.body = append([]byte(nil), body...)
	entry.expires = completed.Add(submitReplayRetention)
	store.storedBytes += int64(len(entry.body))
	close(entry.ready)
	store.mu.Unlock()
	time.AfterFunc(submitReplayRetention, func() { store.remove(entry) })
}

func (store *submissionReplayStore) remove(entry *submissionReplayEntry) {
	store.mu.Lock()
	if store.entries[entry.key] == entry {
		store.storedBytes -= int64(len(entry.body))
		delete(store.entries, entry.key)
	}
	store.mu.Unlock()
}

func (rt *Router) isFormSubmissionRoute(r *http.Request) bool {
	if rt == nil || rt.mux == nil || r == nil || r.Method != http.MethodPost {
		return false
	}
	routeContext := chi.NewRouteContext()
	if !rt.mux.Match(routeContext, http.MethodPost, r.URL.Path) {
		return false
	}
	pattern := routeContext.RoutePattern()
	return pattern != "" && !strings.HasPrefix(pattern, "/api/") && !isExternalIdentityPost(pattern)
}

func submitRequestFingerprint(r *http.Request) ([32]byte, error) {
	hashValue := sha256.New()
	values := make(map[string][]string, len(r.PostForm))
	for name, items := range r.PostForm {
		values[name] = append([]string(nil), items...)
	}
	valueNames := make([]string, 0, len(values))
	for name := range values {
		valueNames = append(valueNames, name)
	}
	sort.Strings(valueNames)
	for _, name := range valueNames {
		writeFingerprintPart(hashValue, "field")
		writeFingerprintPart(hashValue, name)
		writeFingerprintPart(hashValue, strconv.Itoa(len(values[name])))
		for _, item := range values[name] {
			writeFingerprintPart(hashValue, item)
		}
	}
	if r.MultipartForm != nil {
		fileNames := make([]string, 0, len(r.MultipartForm.File))
		for name := range r.MultipartForm.File {
			fileNames = append(fileNames, name)
		}
		sort.Strings(fileNames)
		for _, name := range fileNames {
			writeFingerprintPart(hashValue, "file")
			writeFingerprintPart(hashValue, name)
			writeFingerprintPart(hashValue, strconv.Itoa(len(r.MultipartForm.File[name])))
			for _, file := range r.MultipartForm.File[name] {
				writeFingerprintPart(hashValue, file.Filename)
				fileHandle, err := file.Open()
				if err != nil {
					return [32]byte{}, err
				}
				fileHash := sha256.New()
				_, copyErr := io.Copy(fileHash, fileHandle)
				closeErr := fileHandle.Close()
				if copyErr != nil {
					return [32]byte{}, copyErr
				}
				if closeErr != nil {
					return [32]byte{}, closeErr
				}
				writeFingerprintPart(hashValue, hex.EncodeToString(fileHash.Sum(nil)))
			}
		}
	}
	var result [32]byte
	copy(result[:], hashValue.Sum(nil))
	return result, nil
}

func (rt *Router) limitFormBodyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.isFormSubmissionRoute(r) {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err == nil && (mediaType == "application/x-www-form-urlencoded" || mediaType == "multipart/form-data") {
				body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, submitReplayMaxForm))
				if err != nil {
					http.Error(w, "form body exceeds the size limit", http.StatusRequestEntityTooLarge)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				defer func() {
					if r.MultipartForm != nil {
						_ = r.MultipartForm.RemoveAll()
					}
				}()
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeFingerprintPart(hashValue hash.Hash, value string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = hashValue.Write(length[:])
	_, _ = hashValue.Write([]byte(value))
}

func writeSubmissionResponse(w http.ResponseWriter, status int, header http.Header, body []byte) {
	for name, values := range header {
		w.Header().Del(name)
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (writer *submissionResponseWriter) Header() http.Header {
	return writer.header
}

func (writer *submissionResponseWriter) WriteHeader(status int) {
	if writer.status == 0 {
		writer.status = status
	}
}

func (writer *submissionResponseWriter) Write(body []byte) (int, error) {
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	if writer.header.Get("Content-Type") == "" {
		writer.header.Set("Content-Type", http.DetectContentType(body))
	}
	if writer.tooLarge {
		return len(body), nil
	}
	if writer.body.Len()+len(body) > submitReplayMaxBody {
		writer.tooLarge = true
		return len(body), nil
	}
	return writer.body.Write(body)
}

func isExternalIdentityPost(path string) bool {
	if strings.HasPrefix(path, "/server/auth/saml/") && (strings.HasSuffix(path, "/acs") || strings.HasSuffix(path, "/slo/callback")) {
		return true
	}
	return strings.HasPrefix(path, "/server/auth/oidc/") && strings.HasSuffix(path, "/callback")
}
