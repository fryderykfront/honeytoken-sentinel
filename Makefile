.PHONY: install lint format test serve demo docker-build docker-up docker-down clean

install:
	uv sync

lint:
	uv run ruff check src tests scripts

format:
	uv run ruff format src tests scripts

test:
	uv run pytest -v

serve:
	uv run sentinel serve --host 0.0.0.0 --port 8080

demo:
	uv run python scripts/simulate_attack.py --json-out reports/demo_report.json --md-out reports/demo_report.md

docker-build:
	docker build -t honeytoken-sentinel .

docker-up:
	docker compose up --build

docker-down:
	docker compose down -v

clean:
	rm -rf data reports .pytest_cache .ruff_cache dist build *.db *.db-shm *.db-wal
