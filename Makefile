# Raccourcis de développement. Lancer `make aide` pour la liste.

.PHONY: aide install test lint fmt lab lab-stop clean

aide:
	@echo "Cibles disponibles :"
	@echo "  make install   installe le projet + outils de dev (editable)"
	@echo "  make test      lance les tests pytest"
	@echo "  make lint      vérifie le code avec ruff"
	@echo "  make fmt       corrige automatiquement ce qui peut l'être (ruff)"
	@echo "  make lab       démarre le lab Docker et lance un scan"
	@echo "  make lab-stop  arrête le lab Docker"
	@echo "  make clean     supprime les fichiers temporaires"

install:
	pip install -e ".[dev]"

test:
	python -m pytest -v

lint:
	ruff check .

fmt:
	ruff check --fix .

lab:
	cd lab && docker compose up -d --build && docker compose run --rm scanner

lab-stop:
	cd lab && docker compose down

clean:
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info
	find . -type d -name __pycache__ -exec rm -rf {} +
