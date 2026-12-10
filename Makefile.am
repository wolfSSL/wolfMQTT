# includes append to these:
SUFFIXES =
TESTS =
CLEANFILES =
DISTCLEANFILES =
bin_PROGRAMS =
noinst_HEADERS =
lib_LTLIBRARIES =
man_MANS =
noinst_LTLIBRARIES =
noinst_PROGRAMS =
include_HEADERS =
nobase_include_HEADERS =
check_PROGRAMS =
EXTRA_HEADERS =
BUILT_SOURCES =
EXTRA_DIST =
noinst_SCRIPTS =
check_SCRIPTS =
dist_noinst_SCRIPTS =
dist_doc_DATA =


#includes additional rules from aminclude.am
@INC_AMINCLUDE@
DISTCLEANFILES+= aminclude.am

exampledir = $(docdir)/example
dist_example_DATA=

ACLOCAL_AMFLAGS= -I m4


include src/include.am
include wolfmqtt/include.am
include examples/include.am
include tests/include.am
include scripts/include.am
include IDE/include.am
include cmake/include.am

EXTRA_DIST+= README.md
EXTRA_DIST+= ChangeLog.md
EXTRA_DIST+= LICENSE
EXTRA_DIST+= wolfmqtt.sln
EXTRA_DIST+= wolfmqtt.vcxproj
EXTRA_DIST+= wolfmqtt.vcxproj.filters
EXTRA_DIST+= autogen.sh

TEST_EXTENSIONS=.test
TESTS += $(check_PROGRAMS)

check_SCRIPTS+= $(dist_noinst_SCRIPTS)
TESTS += $(check_SCRIPTS)

# Some test data is distributed under $(srcdir) but referenced by the test
# scripts (and by mosquitto.conf) via paths relative to the build directory:
# the broker test data (mosquitto.conf and its certificates) and the firmware
# example payload (examples/publish.dat). In an out-of-tree build -- notably
# "make distcheck" -- $(srcdir) != $(builddir), so stage a copy into the build
# tree before the tests run. In-tree builds are a no-op.
AM_TESTS_ENVIRONMENT = \
	if test "$(abs_srcdir)" != "$(abs_builddir)"; then \
		$(MKDIR_P) scripts/broker_test examples; \
		cp -f $(srcdir)/scripts/broker_test/mosquitto.conf \
			$(srcdir)/scripts/broker_test/ca-cert.pem \
			$(srcdir)/scripts/broker_test/server-cert.pem \
			$(srcdir)/scripts/broker_test/server-key.pem \
			scripts/broker_test/; \
		cp -f $(srcdir)/examples/publish.dat examples/; \
	fi;

test: check

DISTCLEANFILES+= wolfmqtt-config

clean-local:
	-rm -rf tests/fuzz/corpus
	@if test "$(abs_srcdir)" != "$(abs_builddir)"; then \
		rm -f scripts/broker_test/mosquitto.conf \
			scripts/broker_test/ca-cert.pem \
			scripts/broker_test/server-cert.pem \
			scripts/broker_test/server-key.pem \
			examples/publish.dat; \
		rmdir scripts/broker_test 2>/dev/null || true; \
		rmdir scripts 2>/dev/null || true; \
	fi

maintainer-clean-local:
	-rm Makefile.in
	-rm aclocal.m4
	-rm build-aux/compile
	-rm build-aux/config.guess
	-rm build-aux/config.sub
	-rm build-aux/depcomp
	-rm build-aux/install-sh
	-rm build-aux/ltmain.sh
	-rm build-aux/missing
	-rm wolfmqtt-config
	-rmdir build-aux
	-rm configure
	-rm config.log
	-rm config.status
	-rm config.in
	-rm m4/libtool.m4
	-rm m4/ltoptions.m4
	-rm m4/ltsugar.m4
	-rm m4/ltversion.m4
	-rm m4/lt~obsolete.m4
	find . -type f -name '*~' -exec rm -f '{}' \;
	-rm -f @PACKAGE@-*.tar.gz
	-rm -f @PACKAGE@-*.rpm

# !!!! first line of rule has to start with a hard (real) tab, not spaces
egs:
	$(MAKE) examples/mqttclient/mqttclient;

install-exec-local:	install-generic-config

install-generic-config:
	$(mkinstalldirs) $(DESTDIR)$(bindir)
	$(INSTALL_SCRIPT) @GENERIC_CONFIG@ $(DESTDIR)$(bindir)

uninstall-local:
	-rm -f $(DESTDIR)$(bindir)/@GENERIC_CONFIG@

merge-clean:
	@find ./ | $(GREP) \.gcda | xargs rm -f
	@find ./ | $(GREP) \.gcno | xargs rm -f
	@find ./ | $(GREP) \.gz | xargs rm -f
	@find ./ | $(GREP) \.orig | xargs rm -f
	@find ./ | $(GREP) \.rej | xargs rm -f
	@find ./ | $(GREP) \.rpm | xargs rm -f
	@find ./ | $(GREP) \.THIS | xargs rm -f
	@find ./ | $(GREP) \.OTHER | xargs rm -f
	@find ./ | $(GREP) \.BASE | xargs rm -f
	@find ./ | $(GREP) \~$$ | xargs rm -f

# SBOM. The recipe is the vendored wolfssl-compliance-tooling snapshot in
# tools/sbom/, pinned by tools/sbom/.wolfssl-compliance-tooling-rev.
# wolfMQTT is a library that links wolfSSL when TLS is enabled.
# Feature macros live in the generated wolfmqtt/options.h.
SBOM_PKGNAME      = wolfmqtt
SBOM_LICENSE_FILE = $(srcdir)/LICENSE
SBOM_OPTIONS_H    = $(abs_builddir)/wolfmqtt/options.h
# Per-file headers grant GPL version 3 or any later version. The LICENSE
# file is the GPL-3 text, which does not say "or later", so name the
# expression here. A commercial build can override this.
SBOM_LICENSE_OVERRIDE ?= GPL-3.0-or-later
# ENABLE_MQTT_CURL builds the socket backend on libcurl. That configuration
# defines ENABLE_MQTT_TLS and does not reference a wolfSSL symbol, so the
# SBOM must not record a wolfSSL component. The generator has no libcurl
# dependency slot yet.
if HAVE_LIBCURL
SBOM_DEP_WOLFSSL = no
else
if HAVE_LIBWOLFSSL
SBOM_DEP_WOLFSSL = yes
else
SBOM_DEP_WOLFSSL = no
endif
endif
# --with-libwolfssl-prefix selects this install. Read its version.h when
# the command line does not set WOLFSSL_DIR. An empty result leaves the
# generator's pkg-config lookup in place.
WOLFSSL_PREFIX = @WOLFSSL_PREFIX@
SBOM_WOLFSSL_VERSION = $(if $(WOLFSSL_DIR),,$(shell sed -n 's/.*LIBWOLFSSL_VERSION_STRING[[:space:]]*"\([^"]*\)".*/\1/p' '$(WOLFSSL_PREFIX)/include/wolfssl/version.h' 2>/dev/null))

EXTRA_DIST += tools/sbom/sbom-driver
EXTRA_DIST += tools/sbom/sbom-driver.py
EXTRA_DIST += tools/sbom/gen-sbom
EXTRA_DIST += tools/sbom/sbom.am
EXTRA_DIST += tools/sbom/validate_sbom.py
EXTRA_DIST += tools/sbom/README.md
EXTRA_DIST += tools/sbom/VERSION
EXTRA_DIST += tools/sbom/.wolfssl-compliance-tooling-rev
EXTRA_DIST += tools/sbom/build/install-sbom.cmake
EXTRA_DIST += tools/sbom/build/sbom-fail.cmake
EXTRA_DIST += tools/sbom/build/sbom-paths.cmake
EXTRA_DIST += tools/sbom/build/sbom-validate.cmake
EXTRA_DIST += tools/sbom/build/sbom-with-sde.cmake
EXTRA_DIST += tools/sbom/build/sbom.cmake
EXTRA_DIST += tools/sbom/build/sbom.mk
EXTRA_DIST += tools/sbom/build/uninstall-sbom.cmake
EXTRA_DIST += tools/sbom/frontends/compdb_sbom.py
EXTRA_DIST += tools/sbom/frontends/iar_sbom.py
EXTRA_DIST += tools/sbom/frontends/included_sources.py
EXTRA_DIST += tools/sbom/frontends/zephyr_sbom.py
EXTRA_DIST += scripts/sbom-port.sh
EXTRA_DIST += docs/SBOM.md

include tools/sbom/sbom.am

# Make sure these directories exist
dist-hook:
	$(MKDIR_P) $(distdir)/examples/mqttsimple
	$(MKDIR_P) $(distdir)/examples/aws
	$(MKDIR_P) $(distdir)/examples/azure
	$(MKDIR_P) $(distdir)/examples/firmware
	$(MKDIR_P) $(distdir)/examples/wiot
	$(MKDIR_P) $(distdir)/examples/nbclient
	$(MKDIR_P) $(distdir)/examples/multithread
	$(MKDIR_P) $(distdir)/examples/pub-sub
	$(MKDIR_P) $(distdir)/examples/websocket
	$(MKDIR_P) $(distdir)/tests/fuzz
