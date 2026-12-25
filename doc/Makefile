# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mohammadreza Khellat <mkhellat@beavernets.com>
#
# Build the luks-doctor Info manual from Texinfo source.
#
# Targets:
#   make        / make info   -> luks-doctor.info   (read with: info ./luks-doctor.info)
#   make html                 -> luks-doctor.html   (single-page HTML)
#   make pdf                  -> luks-doctor.pdf     (needs texi2dvi + TeX)
#   make check                -> parse only, fail on any warning
#   make clean                -> remove build products

MAKEINFO = makeinfo
TEXI2ANY = texi2any
MAIN     = luks-doctor.texi
INFO     = luks-doctor.info
SOURCES  = $(MAIN) kdf-comparison.texi

.PHONY: all info html pdf check clean

all: info

info: $(INFO)

$(INFO): $(SOURCES)
	$(MAKEINFO) --no-split -o $@ $(MAIN)

html: $(SOURCES)
	$(TEXI2ANY) --html --no-split -o luks-doctor.html $(MAIN)

pdf: $(SOURCES)
	$(TEXI2ANY) --pdf -o luks-doctor.pdf $(MAIN)

# Parse strictly: build to /dev/null and fail if makeinfo emits ANY
# warning (undefined xref, bad menu, ...). texi2any has no --Werror, so
# we capture stderr and treat a non-empty warning stream as failure.
check: $(SOURCES)
	@err=$$($(MAKEINFO) --no-split -o /dev/null $(MAIN) 2>&1); \
	if [ -n "$$err" ]; then \
	    echo "$$err"; \
	    echo "doc/check: makeinfo emitted warnings (treated as errors)"; \
	    exit 1; \
	fi; \
	echo "doc/check: $(MAIN) parses clean"

clean:
	rm -f $(INFO) luks-doctor.html luks-doctor.pdf \
	      luks-doctor.aux luks-doctor.cp luks-doctor.fn luks-doctor.ky \
	      luks-doctor.log luks-doctor.pg luks-doctor.toc luks-doctor.tp \
	      luks-doctor.vr luks-doctor.dvi
