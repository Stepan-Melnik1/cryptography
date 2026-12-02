# Makefile для лабораторной 04 (C++17, только стандартная библиотека)
CXX      = g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra
SRC      = main.cpp modes.cpp vars.cpp keccak.cpp drbg.cpp x25519.cpp \
           mlkem.cpp mldsa.cpp slh.cpp lms.cpp arch.cpp elgamal.cpp ec.cpp
OBJ      = $(SRC:.cpp=.o)

all: crypto

crypto: $(OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJ)

%.o: %.cpp crypto.h
	$(CXX) $(CXXFLAGS) -c $< -o $@

test: crypto
	./run_tests.sh

clean:
	rm -f $(OBJ) crypto
