# DevSecOps Pipeline Demo - local development and scanning workflow
# Run `make <target>`; see the "Local Development" section of README.md.

IMAGE        := devsecops-demo:latest
APP_DIR      := app
RULES_DIR    := security/semgrep-rules
REQUIREMENTS := $(APP_DIR)/requirements.txt
SBOM_OUT     := sbom.json
PORT         := 5001

.PHONY: run scan secrets sca container-build container-scan sbom test lint all clean

run:
	@echo "==> Starting Flask app on port $(PORT)"
	cd $(APP_DIR) && flask --app app run --host 0.0.0.0 --port $(PORT)

scan:
	@echo "==> Running Semgrep (auto + custom rules) against $(APP_DIR)/"
	semgrep --config auto --config ./$(RULES_DIR)/ $(APP_DIR)/

secrets:
	@echo "==> Running Gitleaks secret detection"
	gitleaks detect --source . --verbose

sca:
	@echo "==> Running pip-audit against $(REQUIREMENTS)"
	pip-audit -r $(REQUIREMENTS)

container-build:
	@echo "==> Building Docker image $(IMAGE)"
	docker build -t $(IMAGE) ./$(APP_DIR)

container-scan:
	@echo "==> Scanning $(IMAGE) with Trivy"
	trivy image $(IMAGE)

sbom:
	@echo "==> Generating CycloneDX SBOM from $(REQUIREMENTS) -> $(SBOM_OUT)"
	cyclonedx-py requirements -i $(REQUIREMENTS) --output-format JSON -o $(SBOM_OUT)

test:
	@echo "==> Running tests"
	python tests/test_aggregate_findings.py

lint: scan secrets
	@echo "==> Lint complete (semgrep + gitleaks)"

all: lint test container-build container-scan
	@echo "==> All checks complete"

clean:
	@echo "==> Removing generated reports and SARIF files"
	rm -f security-report.md security-report.json $(SBOM_OUT)
	find . -path ./.git -prune -o -type f -name '*.sarif' -print -exec rm -f {} +
