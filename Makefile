# =============================================================================
# Makefile: Xayah External C2 Agent
# =============================================================================
#
# Cibles principales :
#   make              → build handler Go
#   make agent        → compile l'agent Windows shellcode x64 (via agent/Makefile)
#   make test         → tests Go
#   make clean        → supprime les artefacts
#   make run-handler  → démarre le handler (requiert MUGEN_PASS=...)
#   make help         → aide
#
# Variables :
#   MUGEN_HOST    Adresse WebSocket du teamserver   (défaut : 127.0.0.1:40056)
#   MUGEN_PATH    Chemin WebSocket du service       (défaut : service-xayah)
#   MUGEN_PASS    Mot de passe du service Mugen     (requis pour run-handler)
#   DEBUG         1 = active les logs DEBUG         (défaut : 0)
#
# Exemple :
#   make run-handler MUGEN_HOST=127.0.0.1:40056 MUGEN_PATH=service-xayah \
#                    MUGEN_PASS=motdepasse DEBUG=1
# =============================================================================

ROOT_DIR    := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
HANDLER_DIR := $(ROOT_DIR)handler
AGENT_DIR   := $(ROOT_DIR)agent
BIN_DIR     := $(ROOT_DIR)bin

MUGEN_HOST  ?= 127.0.0.1:40056
MUGEN_PATH  ?= service-xayah
MUGEN_PASS  ?=
DEBUG       ?= 0

HANDLER_BIN := $(BIN_DIR)/xayah-handler

# ─── Couleurs ────────────────────────────────────────────────────────────────
ESC   := $(shell printf '\033')
BOLD  := $(ESC)[1m
CYAN  := $(ESC)[36m
GREEN := $(ESC)[32m
RED   := $(ESC)[31m
RESET := $(ESC)[0m

.PHONY: all handler agent test clean run-handler help

# ─────────────────────────────────────────────────────────────────────────────
all: handler

# ─── Handler Go ──────────────────────────────────────────────────────────────
handler: $(BIN_DIR)
	@printf '%s\n' "$(CYAN)[Go]$(RESET) compilation handler..."
	@cd $(HANDLER_DIR) && go build -o $(HANDLER_BIN) ./cmd/
	@printf '%s\n' "$(GREEN)[Go]$(RESET) handler compilé → $(HANDLER_BIN)"

# ─── Agent Windows shellcode (nécessite MinGW + nasm + pefile) ───────────────
agent:
	@printf '%s\n' "$(CYAN)[C] $(RESET) compilation agent Windows shellcode..."
	@$(MAKE) -C $(AGENT_DIR) x64
	@printf '%s\n' "$(GREEN)[C] $(RESET) agent compilé → $(AGENT_DIR)/Bin/Xayah.x64.bin"

# ─── Tests ───────────────────────────────────────────────────────────────────
test:
	@printf '%s\n' "$(CYAN)[Go]$(RESET) tests..."
	@cd $(HANDLER_DIR) && go test -race ./...
	@printf '%s\n' "$(GREEN)[OK]$(RESET) tous les tests Go passent"

# ─── Nettoyage ────────────────────────────────────────────────────────────────
clean:
	@printf '%s\n' "$(CYAN)[--]$(RESET) nettoyage..."
	@rm -rf $(BIN_DIR)
	@$(MAKE) -C $(AGENT_DIR) clean 2>/dev/null || true
	@printf '%s\n' "$(GREEN)[OK]$(RESET) nettoyé"

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

# ─── Lancement du handler ────────────────────────────────────────────────────
run-handler: handler
	@if [ -z "$(MUGEN_PASS)" ]; then \
		printf '%s\n' "$(RED)[ERR]$(RESET) MUGEN_PASS est requis :"; \
		printf '%s\n' "  make run-handler MUGEN_HOST=127.0.0.1:40056 MUGEN_PATH=service-xayah MUGEN_PASS=secret"; \
		exit 1; \
	fi
	@printf '%s\n' "$(GREEN)[Go]$(RESET) handler compilé → $(HANDLER_BIN)"
	@DEBUG_FLAG="" ; \
	if [ "$(DEBUG)" = "1" ]; then DEBUG_FLAG="-debug"; fi ; \
	$(HANDLER_BIN) \
		-host  "$(MUGEN_HOST)" \
		-path  "$(MUGEN_PATH)" \
		-pass  "$(MUGEN_PASS)" \
		$$DEBUG_FLAG

# ─── Aide ────────────────────────────────────────────────────────────────────
help:
	@printf '%s\n' "$(BOLD)Xayah: External C2 Agent$(RESET)"
	@printf '%s\n' ""
	@printf '%s\n' "$(CYAN)Cibles disponibles :$(RESET)"
	@printf '%s\n' "  make              → compile le handler Go"
	@printf '%s\n' "  make agent        → compile l'agent Windows shellcode (MinGW + nasm requis)"
	@printf '%s\n' "  make test         → tests unitaires Go"
	@printf '%s\n' "  make clean        → supprime les artefacts"
	@printf '%s\n' "  make run-handler  → lance le handler"
	@printf '%s\n' ""
	@printf '%s\n' "$(CYAN)Variables :$(RESET)"
	@printf '%s\n' "  MUGEN_HOST   (défaut: 127.0.0.1:40056)"
	@printf '%s\n' "  MUGEN_PATH   (défaut: service-xayah)"
	@printf '%s\n' "  MUGEN_PASS   (requis pour run-handler)"
	@printf '%s\n' "  DEBUG        1 pour activer les logs DEBUG (défaut: 0)"
	@printf '%s\n' ""
	@printf '%s\n' "$(CYAN)Compilation de l'agent (prérequis) :$(RESET)"
	@printf '%s\n' "  sudo apt install nasm mingw-w64"
	@printf '%s\n' "  pip3 install pefile"
	@printf '%s\n' "  make agent"
	@printf '%s\n' ""
	@printf '%s\n' "$(CYAN)Exemple complet :$(RESET)"
	@printf '%s\n' "  make run-handler \\"
	@printf '%s\n' "    MUGEN_HOST=127.0.0.1:40056 \\"
	@printf '%s\n' "    MUGEN_PATH=service-xayah \\"
	@printf '%s\n' "    MUGEN_PASS=motdepasse \\"
	@printf '%s\n' "    DEBUG=1"
