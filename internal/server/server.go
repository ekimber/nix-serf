package server

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"nix-serf/internal/narinfo"
	"nix-serf/internal/signing"
	"nix-serf/internal/store"
)

var (
	narInfoRe   = regexp.MustCompile(`^/([0-9a-z]+)\.narinfo$`)
	narRe       = regexp.MustCompile(`^/nar/([0-9a-z]+)-([0-9a-z]+)\.nar$`)
	legacyNarRe = regexp.MustCompile(`^/nar/([0-9a-z]+)\.nar$`)
	logRe       = regexp.MustCompile(`^/log/([0-9a-z]+-[0-9a-zA-Z+._?=-]+)`)
)

// Server implements the Nix binary cache HTTP protocol.
type Server struct {
	Store      store.Store
	StoreDir   string
	Priority   int
	SigningKey *signing.Key
	Logger     *log.Logger
}

func New(st store.Store, storeDir string, priority int, signingKey *signing.Key, logger *log.Logger) *Server {
	trimmed := strings.TrimRight(storeDir, "/")
	if trimmed == "" && storeDir != "" {
		trimmed = "/"
	}
	return &Server{
		Store:      st,
		StoreDir:   trimmed,
		Priority:   priority,
		SigningKey: signingKey,
		Logger:     logger,
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeFixed(w, r, http.StatusMethodNotAllowed, "text/plain", []byte("Method not allowed.\n"))
		return
	}

	path := r.URL.Path

	if path == "/nix-cache-info" {
		body := fmt.Sprintf("StoreDir: %s\nWantMassQuery: 1\nPriority: %d\n", s.StoreDir, s.Priority)
		writeFixed(w, r, http.StatusOK, "text/plain", []byte(body))
		return
	}

	if m := narInfoRe.FindStringSubmatch(path); m != nil {
		s.handleNarInfo(w, r, m[1])
		return
	}

	if m := narRe.FindStringSubmatch(path); m != nil {
		s.handleNar(w, r, m[1], m[2])
		return
	}

	if m := legacyNarRe.FindStringSubmatch(path); m != nil {
		s.handleNar(w, r, m[1], "")
		return
	}

	if m := logRe.FindStringSubmatch(path); m != nil {
		s.handleLog(w, r, m[1])
		return
	}

	writeFixed(w, r, http.StatusNotFound, "text/plain", []byte("File not found.\n"))
}

func (s *Server) handleNarInfo(w http.ResponseWriter, r *http.Request, hashPart string) {
	ctx := r.Context()
	storePath, err := s.Store.PathFromHashPart(ctx, hashPart)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeFixed(w, r, http.StatusNotFound, "text/plain", []byte("No such path.\n"))
		} else {
			s.internalError(w, r, err)
		}
		return
	}

	info, err := s.Store.PathInfo(ctx, storePath)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeFixed(w, r, http.StatusNotFound, "text/plain", []byte("No such path.\n"))
		} else {
			s.internalError(w, r, err)
		}
		return
	}

	body := narinfo.Render(hashPart, info, s.SigningKey)
	writeFixed(w, r, http.StatusOK, "text/x-nix-narinfo", []byte(body))
}

func (s *Server) handleNar(w http.ResponseWriter, r *http.Request, hashPart, expectedNarHash string) {
	ctx := r.Context()
	storePath, err := s.Store.PathFromHashPart(ctx, hashPart)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeFixed(w, r, http.StatusNotFound, "text/plain", []byte("No such path.\n"))
		} else {
			s.internalError(w, r, err)
		}
		return
	}

	info, err := s.Store.PathInfo(ctx, storePath)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeFixed(w, r, http.StatusNotFound, "text/plain", []byte("No such path.\n"))
		} else {
			s.internalError(w, r, err)
		}
		return
	}

	if expectedNarHash != "" && info.NarHash != expectedNarHash {
		writeFixed(w, r, http.StatusNotFound, "text/plain",
			[]byte("Incorrect NAR hash. Maybe the path has been recreated.\n"))
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", strconv.FormatInt(info.NarSize, 10))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	stream, err := s.Store.DumpPath(ctx, storePath)
	if err != nil {
		w.Header().Del("Content-Type")
		w.Header().Del("Content-Length")
		s.internalError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusOK)
	_, copyErr := io.Copy(w, stream)
	closeErr := stream.Close()

	if ctx.Err() == nil {
		if copyErr != nil && s.Logger != nil {
			s.Logger.Printf("error streaming NAR for %s: %v", storePath, copyErr)
		} else if closeErr != nil && s.Logger != nil {
			s.Logger.Printf("nix store dump-path failed for %s: %v", storePath, closeErr)
		}
	}
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	storePath := strings.TrimRight(s.StoreDir, "/") + "/" + name

	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		return
	}

	stream, err := s.Store.Log(ctx, storePath)
	if err != nil {
		s.internalError(w, r, err)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, copyErr := io.Copy(w, stream)
	_ = stream.Close()

	if copyErr != nil && ctx.Err() == nil && s.Logger != nil {
		s.Logger.Printf("error streaming log for %s: %v", storePath, copyErr)
	}
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	if s.Logger != nil {
		s.Logger.Printf("%s %s: %v", r.Method, r.URL.RequestURI(), err)
	}
	writeFixed(w, r, http.StatusInternalServerError, "text/plain", []byte("Internal server error.\n"))
}

func writeFixed(w http.ResponseWriter, r *http.Request, status int, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
