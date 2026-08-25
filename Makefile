.PHONY: setup run demo test docker clean

setup:
	cd backend && pip install -r requirements.txt

run:
	cd backend && python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload

demo:
	bash scripts/run_demo.sh

test:
	cd backend && python -m pytest tests/ -v

docker:
	docker-compose up --build

docker-bg:
	docker-compose up --build -d

clean:
	rm -rf data/*.db data/models/*.pkl __pycache__ **/__pycache__
