# Included by mk/sbom.mk at make time when no toolkit resolved. The
# include path is a variable, so Automake does not parse this file and
# it carries no Automake conditionals. With no toolkit the sbom target
# stops with the two variable names.

sbom install-sbom:
	@echo "ERROR: the SBOM toolkit is not in this tree. See docs/SBOM.md." >&2
	@echo "Set WOLFSSL_DIR to a wolfSSL tree with tools/sbom, or" >&2
	@echo "SBOM_TOOLKIT to a wolfssl-compliance-tooling checkout." >&2
	@exit 1

.PHONY: sbom install-sbom uninstall-sbom

sbomdir = $(docdir)
uninstall-sbom:
	$(RM) "$(DESTDIR)$(sbomdir)/wolfmqtt-$(PACKAGE_VERSION).cdx.json" \
	    "$(DESTDIR)$(sbomdir)/wolfmqtt-$(PACKAGE_VERSION).spdx.json" \
	    "$(DESTDIR)$(sbomdir)/wolfmqtt-$(PACKAGE_VERSION).spdx"
