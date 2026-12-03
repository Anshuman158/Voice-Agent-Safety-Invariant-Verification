SHELL := /bin/bash
PY := ".venv/bin/python"
PORT ?= 8000

.PHONY: setup build seed eval bench test verify release-gate run clean

setup:
	@if [ ! -d ".venv" ]; then \
		python3 -m venv .venv && \
		$(PY) -m pip install --no-cache-dir --require-hashes -r requirements-dev.txt; \
	fi
	@if [ ! -d "ui/node_modules" ]; then \
		cd ui && npm ci --ignore-scripts; \
	fi

build: setup
	cd ui && npm run build

seed: setup
	@mkdir -p data
	PYTHONPATH=. $(PY) scripts/seed_demo.py --calls 250 --workers 4 --db data/safety.db

eval: setup
	@mkdir -p data
	PYTHONPATH=. $(PY) scripts/eval.py --clean 200 --per-fault 25 --seed 42 --json-out data/eval_latest.json

bench: setup
	@mkdir -p data
	PYTHONPATH=. $(PY) scripts/bench.py --calls 100000 --seed 42 --json-out data/bench_latest.json

test: setup
	PYTHONPATH=. $(PY) -m pytest -v

verify: setup
	PYTHONPATH=. $(PY) scripts/release_gate.py --db data/safety.db

run: build seed eval
	@mkdir -p data
	PYTHONPATH=. $(PY) scripts/bench.py --calls 20000 --seed 42 --workers 1,2,4,8 --json-out data/bench_latest.json
	@echo "Starting SentinelVoice Dashboard on http://127.0.0.1:$(PORT) ..."
	PYTHONPATH=. $(PY) -m uvicorn src.api.app:app --host 127.0.0.1 --port $(PORT)

clean:
	rm -rf data/*.db data/*.db-wal data/*.db-shm data/*.json ui/dist
