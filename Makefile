PY ?= python
export PYTHONPATH := src:$(PYTHONPATH)

.PHONY: run docker install seed test cov benchmark benchmark-quick dataset eval clean

run:            ## ONE COMMAND: install pinned deps, init DB, load demo data, start API + dashboard
	$(PY) -m pip install -q -r requirements.txt
	bash scripts/start.sh

docker:         ## same, in a container
	docker compose up --build

install:
	$(PY) -m pip install -r requirements-dev.txt

seed:
	$(PY) scripts/seed.py --if-empty

test:
	$(PY) -m pytest

cov:
	$(PY) -m pytest --cov=voiceguard --cov=frontend --cov-report=term-missing

dataset:        ## regenerate deterministic datasets (fixed seeds)
	$(PY) scripts/generate_dataset.py --seed 42 --n 1200 --out data/synthetic_calls.jsonl
	$(PY) scripts/generate_dataset.py --seed 7 --n 1200 --prefix hold --overlay data/heldout_overlay.json --out data/heldout_calls.jsonl

eval:           ## precision / recall on dev and held-out labelled sets
	$(PY) benchmarks/evaluate_detection.py

benchmark-quick:
	$(PY) benchmarks/run_benchmark.py --phase all --n 10000 --fresh

benchmark:      ## full 100,000-call daily-volume simulation (~4-5 min; resumable with --time-budget)
	$(PY) benchmarks/run_benchmark.py --phase all --n 100000 --fresh
	$(PY) benchmarks/api_load.py

clean:
	rm -rf data/voiceguard.db* benchmarks/out .pytest_cache htmlcov .coverage
