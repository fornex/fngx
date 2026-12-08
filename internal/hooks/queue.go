// SPDX-License-Identifier: GPL-3.0-or-later

package hooks

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// MaxEntries bounds the queue. When it is full, events are folded into
// one full entry with a fixed name, so a flood of cPanel actions (a
// client can call the API in a loop) cannot fill the disk.
const MaxEntries = 1000

// maxEntrySize bounds a queue file.
const maxEntrySize = 64 << 10

// fullName is the entry that stands for every event added while the queue
// was full.
const fullName = "full.json"

// Queue is a directory of entries, one file each. Files are written in
// Tmp and renamed into Dir, so Dir only ever holds complete files and a
// systemd path unit watching it (DirectoryNotEmpty=) never fires on a
// half-written one. Tmp and Dir must be on the same file system.
type Queue struct {
	Dir string
	Tmp string
}

// Add writes an entry.
func (q *Queue) Add(e Entry) error {
	for _, d := range []string{q.Dir, q.Tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	name := fmt.Sprintf("%020d-%s.json", e.Time.UnixNano(), randHex())
	// A rename is never folded into the full entry: a full reconcile
	// cannot recover the old name. Renames are rare and the admin's.
	if n, err := q.count(); err != nil {
		return err
	} else if n >= MaxEntries && e.Rename == nil {
		name = fullName
		e = Entry{Time: e.Time, Event: e.Event, Full: true, Reason: "queue full"}
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tmp := filepath.Join(q.Tmp, name)
	if err := writeSync(tmp, data); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(q.Dir, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeSync(p string, data []byte) (err error) {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // path built from the queue directory
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func (q *Queue) count() (int, error) {
	ents, err := os.ReadDir(q.Dir)
	if err != nil {
		return 0, err
	}
	return len(ents), nil
}

// Item is a queue file and its entry.
type Item struct {
	Name  string
	Entry Entry
}

// Take reads every entry, oldest first. A file that cannot be read or
// decoded becomes a full entry: something happened, and a full reconcile
// is the safe answer. Entries stay in the queue until Remove.
func (q *Queue) Take() ([]Item, error) {
	ents, err := os.ReadDir(q.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var items []Item
	for _, de := range ents {
		it := Item{Name: de.Name()}
		if it.Name == fullName {
			// Events added while this batch runs fold into a new
			// full.json; Remove must not delete that one.
			unique := fmt.Sprintf("%020d-%s-full.json", 0, randHex())
			if err := os.Rename(filepath.Join(q.Dir, fullName), filepath.Join(q.Dir, unique)); err == nil {
				it.Name = unique
			}
		}
		e, err := q.read(it.Name, de)
		if err != nil {
			e = Entry{Full: true, Reason: fmt.Sprintf("queue file %s: %v", de.Name(), err)}
		}
		it.Entry = e
		items = append(items, it)
	}
	slices.SortFunc(items, func(a, b Item) int { return strings.Compare(a.Name, b.Name) })
	return items, nil
}

func (q *Queue) read(name string, de fs.DirEntry) (Entry, error) {
	if !de.Type().IsRegular() {
		return Entry{}, errors.New("not a regular file")
	}
	f, err := os.Open(filepath.Join(q.Dir, name)) //nolint:gosec // name listed from the queue directory
	if err != nil {
		return Entry{}, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxEntrySize+1))
	if err != nil {
		return Entry{}, err
	}
	if len(data) > maxEntrySize {
		return Entry{}, errors.New("too large")
	}
	var e Entry
	if err := json.Unmarshal(data, &e); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Remove deletes the files of items. A file that is already gone is not
// an error; anything else that cannot be removed is.
func (q *Queue) Remove(items []Item) error {
	var errs []error
	for _, it := range items {
		p := filepath.Join(q.Dir, it.Name)
		if err := os.RemoveAll(p); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func randHex() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
