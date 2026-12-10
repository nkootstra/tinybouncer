# Half the cores by default, so a build never starves the rest of the machine.
JOBS ?= $(shell n=$$(getconf _NPROCESSORS_ONLN); echo $$(( n > 1 ? n / 2 : 1 )))
SWIFT_SOURCES := Package.swift Sources Tests Apps

.PHONY: check lint shipping format test schema hooks app app-signed

check: lint shipping test

lint:
	swift format lint --strict --recursive $(SWIFT_SOURCES)

# Fails when tinybouncer or tinybouncer-mcp depends on FakeExtension, TinyBouncerService or
# TinyBouncerStore.
shipping:
	sh Scripts/check-shipping-dependencies.sh

format:
	swift format format --in-place --recursive $(SWIFT_SOURCES)

# A run longer than TEST_TIME_LIMIT seconds is sampled and stopped, so a hung test fails fast with
# where it is stuck instead of holding CI until its job is cancelled.
TEST_TIME_LIMIT ?= 600

test:
	swift build --build-tests -j $(JOBS)
	sh Scripts/test-with-time-limit.sh $(TEST_TIME_LIMIT)

# Regenerates the JSON Schemas in Schemas/; the same test fails `make check` when one is stale.
schema:
	swift build --build-tests -j $(JOBS)
	TINYBOUNCER_WRITE_SCHEMA=1 swift test --skip-build --filter committedSchemaIsUpToDate

hooks:
	git config core.hooksPath .githooks

# The app and the system extension in Apps/. They need macOS and Xcode, so they are not part of
# check. Build output stays in DerivedData/. Xcode keeps its own Package.resolved for the project;
# it gets a copy of the package's, so both builds use the same dependency versions.
XCODE_RESOLVED := Apps/TinyBouncer.xcodeproj/project.xcworkspace/xcshareddata/swiftpm
XCODEBUILD := xcodebuild -project Apps/TinyBouncer.xcodeproj -scheme TinyBouncer \
	-configuration Debug -destination "platform=macOS,arch=$$(uname -m)" \
	-derivedDataPath DerivedData -onlyUsePackageVersionsFromResolvedFile -jobs $(JOBS)

# Unsigned, to check that they compile.
app:
	mkdir -p $(XCODE_RESOLVED) && cp Package.resolved $(XCODE_RESOLVED)/Package.resolved
	$(XCODEBUILD) -quiet CODE_SIGNING_ALLOWED=NO build

# Signed for development with the team in Apps/Config/Local.xcconfig, to install on your own Mac.
# -allowProvisioningUpdates lets Xcode register the app's identifiers with that team.
app-signed:
	mkdir -p $(XCODE_RESOLVED) && cp Package.resolved $(XCODE_RESOLVED)/Package.resolved
	$(XCODEBUILD) -allowProvisioningUpdates build
