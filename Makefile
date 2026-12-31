.PHONY: build test test-native lint

build:
	cargo build --release

test:
	cargo test

ifeq ($(OS),Windows_NT)
test-native:
	cargo test --test native_windows -- --ignored --test-threads=1
else ifeq ($(shell uname -s),Darwin)
test-native:
	cargo test --config 'target."cfg(target_os = \"macos\")".runner = "sudo"' --test native_macos -- --ignored
else
test-native:
	unshare -rn cargo test --test native_linux -- --ignored
	unshare -rn cargo test --test wireguard_linux -- --ignored
	unshare -rn cargo test --test quicv0 -- --ignored
endif

lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
