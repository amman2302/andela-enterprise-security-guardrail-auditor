# Make targets for POSIX shells / Git Bash with make installed.
# Windows PowerShell users: use ./tasks.ps1 <target> (same targets, same commands).
PYTHON ?= python
API_HOST ?= 127.0.0.1
API_PORT ?= 8000
DASHBOARD_PORT ?= 8501

.PHONY: install test coverage lint security check arch run-api run-dashboard init-db seed \
        demo docker-build docker-up docker-seed docker-down clean

## Setup ---------------------------------------------------------------------------------
install:            ## editable install with dev, dashboard and docs extras
	$(PYTHON) -m pip install -e ".[dev,dashboard,docs]"

## Quality -------------------------------------------------------------------------------
test:               ## full test suite
	$(PYTHON) -m pytest -q

coverage:           ## tests with branch coverage (fails under 80%)
	$(PYTHON) -m pytest -q --cov --cov-report=term --cov-report=html

lint:               ## ruff format/check, mypy --strict, architecture contracts
	$(PYTHON) -m ruff format --check .
	$(PYTHON) -m ruff check .
	$(PYTHON) -m mypy
	lint-imports

security:           ## bandit + dependency audit
	bandit -q -c pyproject.toml -r auditor dashboard
	$(PYTHON) -m pip_audit --skip-editable

check: lint security coverage

arch:
	$(PYTHON) -m pytest -m architecture

## Run locally ---------------------------------------------------------------------------
init-db:
	$(PYTHON) scripts/init_db.py

seed:               ## idempotent: scans the samples into 7 days of history
	$(PYTHON) scripts/seed.py

run-api:
	$(PYTHON) -m uvicorn auditor.bootstrap.asgi:create_app --factory --host $(API_HOST) --port $(API_PORT) --reload

run-dashboard:
	$(PYTHON) -m streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port $(DASHBOARD_PORT) --browser.gatherUsageStats false

demo: init-db seed  ## seed, show a failing and a passing gate, then serve API + dashboard
	-$(PYTHON) -m auditor.bootstrap.cli_entry scan samples/terraform/insecure.tf
	$(PYTHON) -m auditor.bootstrap.cli_entry scan samples/terraform/secure.tf
	@echo "API: http://$(API_HOST):$(API_PORT)/docs   Dashboard: http://127.0.0.1:$(DASHBOARD_PORT)"
	$(MAKE) -j2 run-api run-dashboard

## Docker --------------------------------------------------------------------------------
docker-build:
	docker compose build

docker-up:          ## API on 127.0.0.1:8000, dashboard on 127.0.0.1:8501
	docker compose up --build -d --wait

docker-seed:
	docker compose exec api python scripts/seed.py

docker-down:        ## stop; add `-v` by hand to delete the data volume
	docker compose down

clean:
	$(PYTHON) -c "import shutil,glob;[shutil.rmtree(p,True) for p in glob.glob('**/__pycache__',recursive=True)+['.pytest_cache','.ruff_cache','.mypy_cache','htmlcov']]"
