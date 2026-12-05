# atv-net-diag — Apple TV network Check («Сеть») app.
# Run every command from this directory (the one that contains project.yml).

.PHONY: open setup local generate

# setup: if this clone has a repo-root .githooks/, point core.hooksPath at it.
# A clone without that directory regenerates with `xcodegen generate`
# after pull or checkout.
setup:
	@hooks="$$(git rev-parse --show-toplevel 2>/dev/null)/.githooks"; \
	if [ -d "$$hooks" ]; then \
		git config core.hooksPath "$$hooks"; \
		echo "core.hooksPath -> .githooks (versioned git hooks active: post-merge/post-checkout/post-rewrite/post-commit auto-regenerate AtvNetDiag.xcodeproj and refresh Config/Version.xcconfig)"; \
	else \
		echo "no .githooks in this clone; run 'xcodegen generate' from this directory after pull or checkout"; \
	fi

generate:
	xcodegen generate

open: generate
	open AtvNetDiag.xcodeproj

# local: check xcodegen, generate, open. Pick the Apple TV (or the tvOS
# Simulator) as the Run destination and press Run.
local:
	@command -v xcodegen >/dev/null 2>&1 || { echo "error: xcodegen not found — brew install xcodegen"; exit 1; }
	$(MAKE) setup
	xcodegen generate
	open AtvNetDiag.xcodeproj
