# Resolve the SBOM toolkit for the Autotools build. The toolkit is not
# in this tree. See docs/SBOM.md.
#
#   WOLFSSL_DIR   a wolfSSL source tree; the toolkit is its tools/sbom
#                 directory.
#   SBOM_TOOLKIT  a wolfssl-compliance-tooling checkout; the toolkit is
#                 under its share directory. This is the override.
#
# Both layouts put sbom.am next to gen-sbom. The includes below happen
# at make time, so a toolkit can appear after configure ran, and plain
# make and make clean do not need it. Automake parses this file, so it
# carries no make conditionals; the $(if) expressions and the variable
# include path pass through to make untouched.

_WOLFMQTT_SBOM_DIR := \
    $(if $(SBOM_TOOLKIT),$(abspath $(SBOM_TOOLKIT))/share,\
        $(if $(WOLFSSL_DIR),$(abspath $(WOLFSSL_DIR))/tools/sbom))

# gen-sbom and the rest of the toolkit sit beside sbom.am.
SBOM_VENDOR_DIR := $(if $(wildcard $(_WOLFMQTT_SBOM_DIR)/sbom.am),\
    $(_WOLFMQTT_SBOM_DIR))

-include $(if $(SBOM_VENDOR_DIR),$(_WOLFMQTT_SBOM_DIR)/sbom.am,\
    $(srcdir)/mk/sbom-no-toolkit.mk)