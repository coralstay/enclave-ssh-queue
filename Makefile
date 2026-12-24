# ---
# title: Makefile
# description: enclave-ssh-queue 빌드·테스트·macOS .app 번들 패키징·린트 자동화 Makefile
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-14'
# updated_date: '2026-12-24'
# ---
# [왜] SwiftPM 빌드·테스트·모듈 캐시 설정·macOS 메뉴바 .app 번들 생성과 헤더/CLI 감사 명령을 단일 진입점으로 고정한다.
# [동작] build, release, test, app, install, lint 타깃을 제공한다.
# [확인] make test 및 make lint 실행으로 검증한다.
# [한계] macOS 14 이상 Apple Silicon(또는 T2) 및 Swift 6.0+ 도구 체인이 필요하다.

SWIFT_MODCACHE ?= /tmp/enclave-ssh-queue-modcache
SWIFT_EXTRA_FLAGS ?=
TESTING_MACRO_PLUGIN := /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib
SWIFT_TEST_PLUGIN_FLAGS := $(if $(wildcard $(TESTING_MACRO_PLUGIN)),-Xswiftc -load-plugin-library -Xswiftc $(TESTING_MACRO_PLUGIN),)
SWIFT_FLAGS := $(SWIFT_EXTRA_FLAGS) -Xswiftc -module-cache-path -Xswiftc $(SWIFT_MODCACHE)
APP_BUNDLE := dist/EnclaveSSHQueue.app
APP_INSTALL_DIR ?= $(HOME)/Applications
PREFIX ?= $(HOME)/.local

.PHONY: build release test app install-app autostart install uninstall lint tech-stack-check docsync-check smoke-host clean

build:
	mkdir -p $(SWIFT_MODCACHE)
	SWIFTPM_MODULECACHE_OVERRIDE=$(SWIFT_MODCACHE) CLANG_MODULE_CACHE_PATH=$(SWIFT_MODCACHE) \
		swift build $(SWIFT_FLAGS)

release:
	mkdir -p $(SWIFT_MODCACHE)
	SWIFTPM_MODULECACHE_OVERRIDE=$(SWIFT_MODCACHE) CLANG_MODULE_CACHE_PATH=$(SWIFT_MODCACHE) \
		swift build -c release $(SWIFT_FLAGS)

test:
	mkdir -p $(SWIFT_MODCACHE)
	SWIFTPM_MODULECACHE_OVERRIDE=$(SWIFT_MODCACHE) CLANG_MODULE_CACHE_PATH=$(SWIFT_MODCACHE) \
		swift build $(SWIFT_FLAGS)
	SWIFTPM_MODULECACHE_OVERRIDE=$(SWIFT_MODCACHE) CLANG_MODULE_CACHE_PATH=$(SWIFT_MODCACHE) \
		swift test $(SWIFT_FLAGS) $(SWIFT_TEST_PLUGIN_FLAGS)

app: release
	rm -rf $(APP_BUNDLE)
	mkdir -p $(APP_BUNDLE)/Contents/MacOS
	cp .build/release/enclave-ssh-queue $(APP_BUNDLE)/Contents/MacOS/enclave-ssh-queue
	printf '%s\n' \
		'<?xml version="1.0" encoding="UTF-8"?>' \
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
		'<plist version="1.0">' \
		'<dict>' \
		'  <key>CFBundleName</key><string>EnclaveSSHQueue</string>' \
		'  <key>CFBundleDisplayName</key><string>Enclave SSH Queue</string>' \
		'  <key>CFBundleIdentifier</key><string>com.coralstay.enclave-ssh-queue</string>' \
		'  <key>CFBundleVersion</key><string>0.6.0</string>' \
		'  <key>CFBundleShortVersionString</key><string>0.6.0</string>' \
		'  <key>CFBundleExecutable</key><string>enclave-ssh-queue</string>' \
		'  <key>CFBundlePackageType</key><string>APPL</string>' \
		'  <key>LSUIElement</key><true/>' \
		'  <key>NSAppleEventsUsageDescription</key><string>서명 요청이 발생한 iTerm2 창·탭 이름을 대기열 카드에 표시하기 위해 사용합니다.</string>' \
		'</dict>' \
		'</plist>' > $(APP_BUNDLE)/Contents/Info.plist
	codesign --force --options runtime --sign - $(APP_BUNDLE)
	@echo "생성 완료: $(APP_BUNDLE) (실행: open $(APP_BUNDLE))"

install-app: app
	mkdir -p $(APP_INSTALL_DIR)
	rm -rf "$(APP_INSTALL_DIR)/EnclaveSSHQueue.app"
	cp -R $(APP_BUNDLE) "$(APP_INSTALL_DIR)/EnclaveSSHQueue.app"
	@echo "앱 설치 완료: $(APP_INSTALL_DIR)/EnclaveSSHQueue.app"

autostart: install-app
	"$(APP_INSTALL_DIR)/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue" autostart install

install: release
	mkdir -p $(PREFIX)/bin
	install -m 0755 .build/release/enclave-ssh-queue $(PREFIX)/bin/enclave-ssh-queue
	@echo "설치 완료: $(PREFIX)/bin/enclave-ssh-queue"

uninstall:
	rm -f $(PREFIX)/bin/enclave-ssh-queue

lint:
	source-header lint --strict .

tech-stack-check:
	python3 scripts/generate_tech_stack_docs.py --check
	python3 -m unittest discover -s scripts -p "test_*.py" -v

docsync-check:
	~/githubs/bin/docsync check . --strict

smoke-host:
	python3 scripts/smoke_host.py

clean:
	rm -rf .build dist
