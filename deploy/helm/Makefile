CHART := ci-logbook

# Pinned to the version whose output is committed.
HELM_DOCS_VERSION ?= v1.14.2

.PHONY: ci lint template unittest helm-docs helm-docs-check integration

# Everything CI runs without a cluster.
ci: lint template unittest helm-docs-check

lint:
	helm lint $(CHART) --strict
	@set -e; for f in $(CHART)/ci/*.yaml; do echo "== lint $$f"; helm lint $(CHART) --strict -f "$$f"; done

# The chart refuses to render without its required values, so there is no bare
# render.
template:
	@set -e; for f in $(CHART)/ci/*.yaml; do echo "== render $$f"; helm template ci-logbook ./$(CHART) -f "$$f" > /dev/null; done

unittest:
	helm unittest $(CHART)

helm-docs:
	go run github.com/norwoodj/helm-docs/cmd/helm-docs@$(HELM_DOCS_VERSION) --chart-search-root=.

helm-docs-check: helm-docs
	@git diff --exit-code -- $(CHART)/README.md || (echo "README.md is out of date: run 'make -C deploy/helm helm-docs' and commit it" && exit 1)

# In a kind cluster this makes and deletes. IMAGE is a local logbook image.
integration:
	test/integration.sh "$(IMAGE)"
