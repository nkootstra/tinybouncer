# Half the cores by default, so a build never starves the rest of the machine.
JOBS ?= $(shell n=$$(getconf _NPROCESSORS_ONLN); echo $$(( n > 1 ? n / 2 : 1 )))
SWIFT_SOURCES := Package.swift Sources Tests

.PHONY: check lint format test hooks

check: lint test

lint:
	swift format lint --strict --recursive $(SWIFT_SOURCES)

format:
	swift format format --in-place --recursive $(SWIFT_SOURCES)

test:
	swift build --build-tests -j $(JOBS)
	swift test --skip-build

hooks:
	git config core.hooksPath .githooks
