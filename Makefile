.PHONY: all test release clean

all: test

test:
	RUSTFLAGS="-D warnings" cargo test --all-targets
	RUSTFLAGS="-D warnings" cargo build --release
	g++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -Icpp/include cpp/tests/test_cuas_core.cpp -o /tmp/test_cuas_core
	/tmp/test_cuas_core
	python3 verification/cuas_fusion_sim.py

release:
	RUSTFLAGS="-D warnings" cargo build --release

clean:
	cargo clean
	rm -f /tmp/test_cuas_core
