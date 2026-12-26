# =============================================================================
# Makefile: Xayah External C2 Agent
# =============================================================================
#
# Main targets:
#   make              -> build Go handler
#   make agent        -> build Windows x64 shellcode agent (via agent/Makefile)
#   make test         -> Go tests
#   make clean        -> remove build artifacts
#   make run-handler  -> start handler (requires MUGEN_PASS=...)
#   make help         -> help
#
# Variables:
#   MUGEN_HOST    Teamserver WebSocket address   (default: 127.0.0.1:40056)
#   MUGEN_PATH    Service WebSocket path         (default: service-xayah)
#   MUGEN_PASS    Mugen service password         (required for run-handler)
#   DEBUG         1 = enable DEBUG logs          (default: 0)
#
# Example:
#   make run-handler MUGEN_HOST=127.0.0.1:40056 MUGEN_PATH=service-xayah \
#                    MUGEN_PASS=secret DEBUG=1
# =============================================================================

ROOT_DIR    := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
HANDLER_DIR := $(ROOT_DIR)handler
AGENT_DIR   := $(ROOT_DIR)agent
BIN_DIR     := $(ROOT_DIR)bin

MUGEN_HOST  ?= 127.0.0.1:40056
MUGEN_PATH  ?= service-endpoint
MUGEN_PASS  ?=
DEBUG       ?= 0

HANDLER_BIN := $(BIN_DIR)/xayah-handler

# --- Colors -------------------------------------------------------------------
ESC   := $(shell printf '\033')
BOLD  := $(ESC)[1m
CYAN  := $(ESC)[36m
GREEN := $(ESC)[32m
RED   := $(ESC)[31m
RESET := $(ESC)[0m

.PHONY: all handler agent lab-agent test clean run-handler help

# ------------------------------------------------------------------------------
all: handler

# --- Go handler ---------------------------------------------------------------
handler: $(BIN_DIR)
	@printf '%s\n' "$(CYAN)[Go]$(RESET) building handler..."
	@cd $(HANDLER_DIR) && go build -o $(HANDLER_BIN) ./cmd/
	@printf '%s\n' "$(GREEN)[Go]$(RESET) handler built -> $(HANDLER_BIN)"

# --- Windows shellcode agent (needs MinGW + nasm + pefile) --------------------
agent:
	@printf '%s\n' "$(CYAN)[C] $(RESET) building Windows shellcode agent..."
	@$(MAKE) -C $(AGENT_DIR) x64
	@printf '%s\n' "$(GREEN)[C] $(RESET) agent built -> $(AGENT_DIR)/Bin/Xayah.x64.bin"

# VirtualBox NAT lab (C2 https://10.0.2.2:40056/xayah) — copy Bin/* into the VM
lab-agent:
	@bash "$(ROOT_DIR)scripts/build-lab-agent.sh"

# --- Tests --------------------------------------------------------------------
test:
	@printf '%s\n' "$(CYAN)[Go]$(RESET) running tests..."
	@cd $(HANDLER_DIR) && go test -race ./...
	@printf '%s\n' "$(GREEN)[OK]$(RESET) all Go tests passed"

# --- Clean --------------------------------------------------------------------
clean:
	@printf '%s\n' "$(CYAN)[--]$(RESET) cleaning..."
	@rm -rf $(BIN_DIR)
	@$(MAKE) -C $(AGENT_DIR) clean 2>/dev/null || true
	@printf '%s\n' "$(GREEN)[OK]$(RESET) clean"

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

# --- Run handler --------------------------------------------------------------
run-handler: handler
	@if [ -z "$(MUGEN_PASS)" ]; then \
		printf '%s\n' "$(RED)[ERR]$(RESET) MUGEN_PASS is required:"; \
		printf '%s\n' "  make run-handler MUGEN_HOST=127.0.0.1:40056 MUGEN_PATH=service-xayah MUGEN_PASS=secret"; \
		exit 1; \
	fi
	@printf '%s\n' "$(GREEN)[Go]$(RESET) handler built -> $(HANDLER_BIN)"
	@DEBUG_FLAG="" ; \
	if [ "$(DEBUG)" = "1" ]; then DEBUG_FLAG="-debug"; fi ; \
	$(HANDLER_BIN) \
		-host  "$(MUGEN_HOST)" \
		-path  "$(MUGEN_PATH)" \
		-pass  "$(MUGEN_PASS)" \
		$$DEBUG_FLAG

# --- Help ---------------------------------------------------------------------
help:
	@printf '%s\n' "$(BOLD)Xayah: External C2 Agent$(RESET)"
	@printf '%s\n' ""
	@printf '%s\n' "$(CYAN)Available targets:$(RESET)"
	@printf '%s\n' "  make              -> build Go handler"
	@printf '%s\n' "  make agent        -> build Windows shellcode agent (MinGW + nasm required)"
	@printf '%s\n' "  make lab-agent    -> agent for VBox NAT VM (10.0.2.2:40056 TLS)"
	@printf '%s\n' "  make test         -> Go unit tests"
	@printf '%s\n' "  make clean        -> remove build artifacts"
	@printf '%s\n' "  make run-handler  -> start the handler"
	@printf '%s\n' ""
	@printf '%s\n' "$(CYAN)Variables:$(RESET)"
	@printf '%s\n' "  MUGEN_HOST   (default: 127.0.0.1:40056)"
	@printf '%s\n' "  MUGEN_PATH   (default: service-xayah)"
	@printf '%s\n' "  MUGEN_PASS   (required for run-handler)"
	@printf '%s\n' "  DEBUG        1 to enable DEBUG logs (default: 0)"
	@printf '%s\n' ""
	@printf '%s\n' "$(CYAN)Agent build prerequisites:$(RESET)"
	@printf '%s\n' "  sudo apt install nasm mingw-w64"
	@printf '%s\n' "  cd agent && make deps   # .venv + pefile (recommended on Arch)"
	@printf '%s\n' "  make agent"
	@printf '%s\n' ""
	@printf '%s\n' "$(CYAN)Full example:$(RESET)"
	@printf '%s\n' "  make run-handler \\"
	@printf '%s\n' "    MUGEN_HOST=127.0.0.1:40056 \\"
	@printf '%s\n' "    MUGEN_PATH=service-xayah \\"
	@printf '%s\n' "    MUGEN_PASS=secret \\"
	@printf '%s\n' "    DEBUG=1"
