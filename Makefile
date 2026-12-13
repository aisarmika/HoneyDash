# Convenience wrappers; every target is a plain docker compose / python command.
COMPOSE ?= docker compose
PROFILES = --profile demo --profile honeypots --profile geoip
# The decoy lab is an extra compose file on top of the main one.
LAB = $(COMPOSE) -f docker-compose.yml -f lab/compose.yml

.PHONY: help env up demo honeypots geoip lab lab-attack lab-down down clean logs test lint format

help:
	@echo "make env        create .env with random secrets (once)"
	@echo "make up         dashboard only (db + backend + frontend) on 127.0.0.1"
	@echo "make demo       dashboard + 7 days of demo data + live attack simulator"
	@echo "make honeypots  also start Cowrie and Dionaea (bound to 127.0.0.1)"
	@echo "make geoip      download MaxMind GeoLite2 (needs GEOIPUPDATE_* in .env)"
	@echo "make lab        dashboard + a company network with two OpenCanary decoys"
	@echo "make lab-attack run the scripted intruder against the decoys"
	@echo "make lab-down   stop the dashboard and the lab (data is kept)"
	@echo "make down       stop everything (data is kept)"
	@echo "make clean      stop everything and DELETE all data volumes"
	@echo "make test       run the test suite (needs Docker for PostgreSQL)"
	@echo "make lint       ruff lint + format check"

.env:
	python3 scripts/init_env.py

env: .env

up: .env
	$(COMPOSE) up -d --build

demo: .env
	$(COMPOSE) --profile demo up -d --build

honeypots: .env
	$(COMPOSE) --profile honeypots up -d --build

geoip: .env
	$(COMPOSE) --profile geoip up -d geoipupdate

lab: .env
	$(LAB) up -d --build --wait

PAUSE ?= 2
lab-attack:
	$(LAB) run --rm --build -e PAUSE=$(PAUSE) intruder

lab-down:
	$(LAB) --profile attack down

down:
	$(LAB) $(PROFILES) --profile attack down

clean:
	$(LAB) $(PROFILES) --profile attack down -v

logs:
	$(COMPOSE) logs -f --tail=100

test:
	./scripts/test.sh

lint:
	ruff check .
	ruff format --check .

format:
	ruff check --fix .
	ruff format .
