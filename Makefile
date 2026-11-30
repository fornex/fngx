PKG      := github.com/fornex/fngx
CMD      := $(notdir $(wildcard cmd/*))
ifneq ($(words $(CMD)),1)
$(error expected exactly one directory in cmd/, found: $(CMD))
endif

# Without a tag the version stays "dev"; the commit is recorded separately.
# Overrides must not contain spaces.
VERSION  ?= $(shell git describe --tags --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
VERSION  := $(VERSION)
COMMIT   := $(COMMIT)
# -buildid= and -trimpath make the binary depend only on the source and the
# Go version, so a release can be rebuilt bit for bit.
LDFLAGS  :=-s -w -buildid= -X $(PKG)/internal/product.Version=$(VERSION) -X $(PKG)/internal/product.Commit=$(COMMIT)

.PHONY: all build build-linux dist test lint fmt clean

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(CMD) ./cmd/$(CMD)

# Target servers are x86_64 Linux.
build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(CMD)-linux-amd64 ./cmd/$(CMD)

# Release archive (I-1): the program, the installer script and the nginx
# build, unpacked and run on the server as described in docs/install.md.
# With GNU tar the archive is reproducible: sorted names, fixed owner, modes
# and times (the commit time), and gzip without a time stamp. bsdtar (macOS)
# makes a working archive that is not reproducible.
DIST     := dist/$(CMD)-$(VERSION)-linux-amd64
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
TAR_REPRO := $(shell tar --version 2>/dev/null | grep -q 'GNU tar' && echo --sort=name --owner=0 --group=0 --numeric-owner --mode=u+rwX,go+rX,go-w --mtime=@$(SOURCE_DATE_EPOCH) --format=gnu)
dist: build-linux
	rm -rf $(DIST) $(DIST).tar $(DIST).tar.gz
	mkdir -p $(DIST)/build $(DIST)/docs
	cp bin/$(CMD)-linux-amd64 $(DIST)/$(CMD)
	cp build/release/install.sh LICENSE README.md $(DIST)/
	cp -R build/nginx $(DIST)/build/
	cp docs/install.md docs/build.md docs/hooks.md docs/releases.md $(DIST)/docs/
	COPYFILE_DISABLE=1 tar --no-xattrs $(TAR_REPRO) -C dist -cf $(DIST).tar $(notdir $(DIST))
	gzip -n -9 $(DIST).tar
	rm -rf $(DIST)

test:
	go test -race -count=1 ./...

lint:
	go vet ./...
	golangci-lint run

fmt:
	gofmt -w .

clean:
	rm -rf bin dist coverage.out
