.PHONY: build test test-native lint

build:
	cargo build --release

test:
	cargo test

test-native:
	unshare -rn cargo test --test native_linux -- --ignored

lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
