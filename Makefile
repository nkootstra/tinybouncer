# Half the cores by default, so a build never starves the rest of the machine.
JOBS ?= $(shell n=$$(getconf _NPROCESSORS_ONLN); echo $$(( n > 1 ? n / 2 : 1 )))
SWIFT_SOURCES := Package.swift Sources Tests

.PHONY: check lint shipping format test schema hooks

check: lint shipping test

lint:
	swift format lint --strict --recursive $(SWIFT_SOURCES)

# Fails when tinybouncer or tinybouncer-mcp depends on FakeExtension, TinyBouncerService or
# TinyBouncerStore.
shipping:
	sh Scripts/check-shipping-dependencies.sh

format:
	swift format format --in-place --recursive $(SWIFT_SOURCES)

test:
	swift build --build-tests -j $(JOBS)
	swift test --skip-build

# Regenerates the JSON Schemas in Schemas/; the same test fails `make check` when one is stale.
schema:
	swift build --build-tests -j $(JOBS)
	TINYBOUNCER_WRITE_SCHEMA=1 swift test --skip-build --filter committedSchemaIsUpToDate

hooks:
	git config core.hooksPath .githooks
