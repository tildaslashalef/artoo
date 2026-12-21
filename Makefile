# artoo — thin wrapper over build.zig.
#
#   make            debug build
#   make test       offline tests + zig fmt --check + Linux cross-builds
#                   + leak-check (private terms, when the list exists)
#   make test-linux the tests on a Linux machine, through an untracked
#                   scripts/local/test-linux.sh of your own
#   make leak-check private words from ../homelab/private-terms
#   make install    ReleaseSafe build → ~/.local/bin/artoo + fish completion
#                   (COMPLETION=zsh|bash|none to change or skip it); on a Mac
#                   with an "Apple Development" certificate, signed with it
#   make run ARGS="gw info"

ZIG    ?= zig
PREFIX ?= $(HOME)/.local
BINDIR := $(PREFIX)/bin

# Shell completion installed with the binary; the script asks
# the binary on every Tab, so it never goes stale.
COMPLETION      ?= fish
XDG_CONFIG_HOME ?= $(HOME)/.config
COMPLETION_fish := $(XDG_CONFIG_HOME)/fish/completions/artoo.fish
COMPLETION_zsh  := $(PREFIX)/share/zsh/site-functions/_artoo
COMPLETION_bash := $(PREFIX)/share/bash-completion/completions/artoo
COMPLETION_FILE := $(COMPLETION_$(COMPLETION))

# On macOS the installed binary is signed with the keychain's Apple
# Development certificate when there is one (by hash: a renewal can leave
# two with the same name), else it keeps the linker's ad hoc signature.
SIGN_ID := $(shell security find-identity -p codesigning 2>/dev/null | awk '/"Apple Development: /{print $$2; exit}')
SIGN    := $(if $(SIGN_ID),codesign --force --identifier artoo --sign $(SIGN_ID),true)

.DEFAULT_GOAL := build
.PHONY: build test test-linux fmt install run clean leak-check hooks

build:
	@$(ZIG) build

test: leak-check
	@$(ZIG) build test fmt cross

# `make test` only compiles for Linux; this runs the tests there. The
# script names a machine of one lab, so it stays out of the repository.
test-linux:
	@test -x scripts/local/test-linux.sh || { echo "test-linux: write scripts/local/test-linux.sh (untracked): copy the tree to a Linux machine and run 'zig build test fmt' there; or 'gh workflow run ci.yml'" >&2; exit 1; }
	@scripts/local/test-linux.sh

leak-check:
	@scripts/leak-check.sh

fmt:
	@$(ZIG) fmt build.zig build.zig.zon src

# Stage next to the target and rename: replacing a running binary in place
# can fail with "text file busy".
install:
ifneq ($(COMPLETION),none)
	@test -n "$(COMPLETION_FILE)" || { echo "COMPLETION must be fish, zsh, bash or none"; exit 2; }
endif
	@$(ZIG) build -Doptimize=ReleaseSafe --prefix zig-out/release
	@install -d $(BINDIR)
	@install -m 0755 zig-out/release/bin/artoo $(BINDIR)/.artoo.tmp
	@$(SIGN) $(BINDIR)/.artoo.tmp
	@mv $(BINDIR)/.artoo.tmp $(BINDIR)/artoo
	@echo "installed $(BINDIR)/artoo ($$($(BINDIR)/artoo --version))"
ifneq ($(COMPLETION),none)
	@install -d $(dir $(COMPLETION_FILE))
	@$(BINDIR)/artoo completion $(COMPLETION) > $(COMPLETION_FILE)
	@echo "installed $(COMPLETION_FILE) ($(COMPLETION) completion)"
endif

run: build
	@./zig-out/bin/artoo $(ARGS)

clean:
	@rm -rf zig-out .zig-cache

# The commit-msg hook that refuses attribution (AGENTS.md).
hooks:
	git config core.hooksPath scripts/hooks
	@echo "hooks: core.hooksPath = scripts/hooks"
