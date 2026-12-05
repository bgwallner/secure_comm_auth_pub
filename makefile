# Compiler and flags
CXX := g++
CXXFLAGS := -std=c++20 -Wall -Wextra -Wpedantic -O2 -Icommon -Ibotan/include -Ibotan/include/botan-3
LDFLAGS := -pthread -lrt -ldl

# Library path and static library
LIB := botan/lib/libbotan-3.a

# Directories
SENDER_DIR := sender
RECEIVER_DIR := receiver
ADVERSARY_DIR := adversary
CLEANUP_DIR := queue_cleanup
OUT_DIR := output

# Sources
SENDER_SRC := $(SENDER_DIR)/sender.cpp
RECEIVER_SRC := $(RECEIVER_DIR)/receiver.cpp
ADVERSARY_SRC := $(ADVERSARY_DIR)/adversary.cpp
CLEANUP_SRC := $(CLEANUP_DIR)/queue_cleanup.cpp

# Objects
SENDER_OBJ := $(OUT_DIR)/sender.o
RECEIVER_OBJ := $(OUT_DIR)/receiver.o
ADVERSARY_OBJ := $(OUT_DIR)/adversary.o
CLEANUP_OBJ := $(OUT_DIR)/queue_cleanup.o

# Binaries
SENDER_BIN := $(OUT_DIR)/sender
RECEIVER_BIN := $(OUT_DIR)/receiver
ADVERSARY_BIN := $(OUT_DIR)/adversary
CLEANUP_BIN := $(OUT_DIR)/queue_cleanup

# Number of jobs for parallel build (optional)
JOBS ?= 1

# Ensure required library exists
ifeq ($(wildcard $(LIB)),)
$(error Required library '$(LIB)' not found. Build botan_cmac or set LIB path.)
endif

# Default target
all: $(OUT_DIR) $(SENDER_BIN) $(RECEIVER_BIN) $(ADVERSARY_BIN) $(CLEANUP_BIN)

# Create output directory
$(OUT_DIR):
	mkdir -p $(OUT_DIR)

# Build sender object
$(SENDER_OBJ): $(SENDER_SRC) | $(OUT_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Build receiver object
$(RECEIVER_OBJ): $(RECEIVER_SRC) | $(OUT_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Build adversary object
$(ADVERSARY_OBJ): $(ADVERSARY_SRC) | $(OUT_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Build queue cleanup object
$(CLEANUP_OBJ): $(CLEANUP_SRC) | $(OUT_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Link sender
$(SENDER_BIN): $(SENDER_OBJ) | $(OUT_DIR)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS) $(LIB)

# Link receiver
$(RECEIVER_BIN): $(RECEIVER_OBJ) | $(OUT_DIR)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS) $(LIB)

# Link adversary
$(ADVERSARY_BIN): $(ADVERSARY_OBJ) | $(OUT_DIR)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

# Link queue cleanup utility
$(CLEANUP_BIN): $(CLEANUP_OBJ) | $(OUT_DIR)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

# Clean binaries/objects
clean:
	rm -rf $(OUT_DIR)/*

.PHONY: all clean

