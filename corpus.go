// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Asama Inc.

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// recordingExts are the files a data directory serves: snmpsim recordings
// and snmpwalk output saved as text.
var recordingExts = []string{snmprecExt, ".walk", ".txt"}

// corpus is a directory of recordings, each named by its path relative to
// the directory without the extension ("sub/name"). As in snmpsim, that name
// is the SNMP community that selects it. Recordings load on first use.
type corpus struct {
	names []string
	recs  map[string]*recording
}

type recording struct {
	path string
	once sync.Once
	st   *store
	err  error
}

func (r *recording) load() (*store, error) {
	r.once.Do(func() {
		vals, err := loadRecording(r.path)
		if err != nil {
			r.err = err
			return
		}
		r.st, r.err = newStore(vals)
	})
	return r.st, r.err
}

// openCorpus indexes path: a directory of recordings, or one recording file.
func openCorpus(dir string) (*corpus, error) {
	c := &corpus{recs: map[string]*recording{}}
	if fi, err := os.Stat(dir); err != nil {
		return nil, err
	} else if !fi.IsDir() {
		ext := filepath.Ext(dir)
		name := strings.TrimSuffix(filepath.Base(dir), ext)
		c.recs[name] = &recording{path: dir}
		c.names = []string{name}
		return c, nil
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		ext := filepath.Ext(path)
		if !hasExt(ext) {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(strings.TrimSuffix(rel, ext))
		if prev, ok := c.recs[name]; ok {
			return fmt.Errorf("%s and %s both map to community %q", prev.path, path, name)
		}
		c.recs[name] = &recording{path: path}
		c.names = append(c.names, name)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(c.names) == 0 {
		return nil, fmt.Errorf("no recordings (%s) under %s", strings.Join(recordingExts, ", "), dir)
	}
	sort.Strings(c.names)
	return c, nil
}

func hasExt(ext string) bool {
	for _, e := range recordingExts {
		if ext == e {
			return true
		}
	}
	return false
}

// byCommunity resolves a request's community to its recording.
func (c *corpus) byCommunity(community string) (*store, bool) {
	r, ok := c.recs[community]
	if !ok {
		return nil, false
	}
	st, err := r.load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", community, err)
		return nil, false
	}
	return st, true
}

// fixed serves one recording to a single community.
func fixed(community string, r *recording) resolver {
	return func(c string) (*store, bool) {
		if c != community {
			return nil, false
		}
		st, err := r.load()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", r.path, err)
			return nil, false
		}
		return st, true
	}
}
