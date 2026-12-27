# Trit B-core ("Break Core") — Standalone Cross-Platform Makefile
# Zero external dependencies (standard C++17 + pthreads; optional Apple Compression / zlib)

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

CXX      ?= c++
CXXFLAGS := -std=c++17 -O3 -Wall -Wextra -Werror -Iinclude
BIN_DIR  := bin

ifeq ($(UNAME_S),Darwin)
  LIB_EXT      := dylib
  SHLIB_FLAGS  := -dynamiclib -install_name @rpath/libtit_bcore.dylib
  LDFLAGS      := -lz -lcompression -lpthread
else
  LIB_EXT      := so
  SHLIB_FLAGS  := -shared -fPIC
  HAVE_ZLIB    := $(shell printf '#include <zlib.h>\nint main(){return 0;}\n' | $(CXX) -x c++ - -lz -o /dev/null 2>/dev/null && echo 1 || echo 0)
  ifeq ($(HAVE_ZLIB),1)
    LDFLAGS    := -lz -lpthread
  else
    CXXFLAGS   += -DTIT_NO_ZLIB
    LDFLAGS    := -lpthread
  endif
endif

LIB_BCORE      := $(BIN_DIR)/libtit_bcore.$(LIB_EXT)
TEST_BIN       := $(BIN_DIR)/test_tit_dual_rail_m4
TEST_GEN_BIN   := $(BIN_DIR)/test_tit_bcore_generic
BENCH_BIN      := $(BIN_DIR)/bench_bcore
CPP_DEMO_BIN   := $(BIN_DIR)/cpp_generic_demo

.PHONY: all lib test bench cpp-demo python-demo clean

all: lib $(TEST_BIN) $(TEST_GEN_BIN) $(BENCH_BIN) $(CPP_DEMO_BIN)

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

lib: $(LIB_BCORE)

$(LIB_BCORE): src/tit_bcore_c_api.cpp include/tit_bcore_c_api.h include/tit_dual_rail_m4.hpp | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) $(SHLIB_FLAGS) src/tit_bcore_c_api.cpp -o $@ $(LDFLAGS)

$(TEST_BIN): tests/test_tit_dual_rail_m4.cpp include/tit_dual_rail_m4.hpp | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) tests/test_tit_dual_rail_m4.cpp -o $@ $(LDFLAGS)

$(TEST_GEN_BIN): tests/test_tit_bcore_generic.cpp include/trit_bcore_generic.hpp | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) tests/test_tit_bcore_generic.cpp -o $@ -lpthread

$(BENCH_BIN): bench/bench_bcore.cpp $(LIB_BCORE) include/tit_bcore_c_api.h | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) bench/bench_bcore.cpp -L$(BIN_DIR) -ltit_bcore -Wl,-rpath,'@executable_path' -Wl,-rpath,'$$ORIGIN' -o $@ $(LDFLAGS)

$(CPP_DEMO_BIN): examples/cpp_generic_demo.cpp include/trit_bcore_generic.hpp | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) examples/cpp_generic_demo.cpp -o $@ -lpthread

test: $(TEST_BIN) $(TEST_GEN_BIN)
	./$(TEST_BIN)
	./$(TEST_GEN_BIN)

bench: $(BENCH_BIN)
	./$(BENCH_BIN) examples/sample_s77.TiTF

cpp-demo: $(CPP_DEMO_BIN)
	./$(CPP_DEMO_BIN)

python-demo: lib
	python3 examples/python_bcore_demo.py

clean:
	rm -rf $(BIN_DIR)
